"""Canonical contracts for selective closure over retained Component catalogs.

Component identity stays strictly separate from target, architecture, flavor
selectors, build options, and output variants. Catalog membership is distinct
from selection, build, and independent acceptance.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .identity import ComponentCoordinate, ContentIdentity, canonical_identity
from .paths import canonical_relative_posix_path

RETAINED_VARIANT_PROFILE_SCHEMA = "literate-ai/retained-variant-profile@1"
RETAINED_UNIT_CONDITION_SCHEMA = "literate-ai/retained-unit-condition@1"
RETAINED_CATALOG_DEPENDENCY_SCHEMA = "literate-ai/retained-catalog-dependency@1"
RETAINED_CATALOG_UNIT_SCHEMA = "literate-ai/retained-catalog-unit@1"
RETAINED_CATALOG_UNIT_PLAN_SCHEMA = "literate-ai/retained-catalog-unit-plan@1"
RETAINED_CATALOG_CLOSURE_PLAN_SCHEMA = "literate-ai/retained-catalog-closure-plan@1"
RETAINED_CATALOG_UNIT_EXECUTION_SCHEMA = "literate-ai/retained-catalog-unit-execution@1"
RETAINED_CATALOG_CLOSURE_REPORT_SCHEMA = "literate-ai/retained-catalog-closure-report@1"


def _require_non_empty_text(value: Any, *, label: str) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


def _require_sorted_unique_strings(value: Any, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple or any(
        type(item) is not str or not item.strip() for item in value
    ):
        raise ValueError(f"{label} must be a tuple of non-empty strings")
    if value != tuple(sorted(value)) or len(set(value)) != len(value):
        raise ValueError(f"{label} must be unique and sorted")
    return value


def _require_sorted_options(value: Any, *, label: str) -> tuple[tuple[str, str], ...]:
    if type(value) is not tuple:
        raise ValueError(f"{label} must be a tuple of (key, value) pairs")
    keys: list[str] = []
    for pair in value:
        if (
            type(pair) is not tuple
            or len(pair) != 2
            or type(pair[0]) is not str
            or not pair[0].strip()
            or type(pair[1]) is not str
        ):
            raise ValueError(f"{label} entries must be (non-empty str, str) pairs")
        keys.append(pair[0])
    if keys != sorted(keys) or len(set(keys)) != len(keys):
        raise ValueError(f"{label} keys must be unique and sorted")
    return value


def _require_command_argv(value: Any, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple or any(
        type(item) is not str or not item for item in value
    ):
        raise ValueError(f"{label} must be a tuple of non-empty argv strings")
    return value


class RetainedUnitDependencyKind(StrEnum):
    NATIVE = "native"
    BOOTSTRAP = "bootstrap"
    TOOLCHAIN = "toolchain"
    SHARED_INFRASTRUCTURE = "shared-infrastructure"


class RetainedUnitLifecycleState(StrEnum):
    UNSELECTED = "unselected"
    UNSUPPORTED = "unsupported"
    SELECTED = "selected"
    BUILT_UNTESTED = "built-untested"
    ACCEPTED = "accepted"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class RetainedVariantProfile:
    """Build/target/variant dimensions kept separate from Component identity."""

    target: str
    architecture: str
    flavor_selectors: tuple[str, ...] = ()
    options: tuple[tuple[str, str], ...] = ()
    output_variant: str = "default"

    def __post_init__(self) -> None:
        _require_non_empty_text(self.target, label="variant target")
        _require_non_empty_text(self.architecture, label="variant architecture")
        _require_sorted_unique_strings(
            self.flavor_selectors, label="variant flavor_selectors"
        )
        _require_sorted_options(self.options, label="variant options")
        _require_non_empty_text(self.output_variant, label="variant output_variant")

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def option_map(self) -> dict[str, str]:
        return dict(self.options)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_VARIANT_PROFILE_SCHEMA,
            "target": self.target,
            "architecture": self.architecture,
            "flavor_selectors": list(self.flavor_selectors),
            "options": [{"key": key, "value": value} for key, value in self.options],
            "output_variant": self.output_variant,
        }

    @classmethod
    def from_dict(cls, value: Any) -> RetainedVariantProfile:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "target",
            "architecture",
            "flavor_selectors",
            "options",
            "output_variant",
        }:
            raise ValueError("Invalid retained variant profile fields")
        if value["schema"] != RETAINED_VARIANT_PROFILE_SCHEMA:
            raise ValueError("Unsupported retained variant profile schema")
        if not isinstance(value["flavor_selectors"], list) or not isinstance(
            value["options"], list
        ):
            raise ValueError("Variant selectors and options must be lists")
        options: list[tuple[str, str]] = []
        for item in value["options"]:
            if not isinstance(item, dict) or set(item) != {"key", "value"}:
                raise ValueError("Invalid variant option record")
            options.append((item["key"], item["value"]))
        return cls(
            target=value["target"],
            architecture=value["architecture"],
            flavor_selectors=tuple(value["flavor_selectors"]),
            options=tuple(options),
            output_variant=value["output_variant"],
        )


@dataclass(frozen=True, slots=True)
class RetainedUnitCondition:
    """Explicit variant predicate for conditional dependencies or unit support."""

    targets: tuple[str, ...] = ()
    architectures: tuple[str, ...] = ()
    required_flavors: tuple[str, ...] = ()
    required_options: tuple[tuple[str, str], ...] = ()
    output_variants: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_sorted_unique_strings(self.targets, label="condition targets")
        _require_sorted_unique_strings(
            self.architectures, label="condition architectures"
        )
        _require_sorted_unique_strings(
            self.required_flavors, label="condition required_flavors"
        )
        _require_sorted_options(
            self.required_options, label="condition required_options"
        )
        _require_sorted_unique_strings(
            self.output_variants, label="condition output_variants"
        )

    def matches(self, variant: RetainedVariantProfile) -> bool:
        if not isinstance(variant, RetainedVariantProfile):
            raise TypeError("Typed RetainedVariantProfile required")
        if self.targets and variant.target not in self.targets:
            return False
        if self.architectures and variant.architecture not in self.architectures:
            return False
        if self.output_variants and variant.output_variant not in self.output_variants:
            return False
        selectors = set(variant.flavor_selectors)
        if any(flavor not in selectors for flavor in self.required_flavors):
            return False
        options = variant.option_map()
        for key, expected in self.required_options:
            if options.get(key) != expected:
                return False
        return True

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_UNIT_CONDITION_SCHEMA,
            "targets": list(self.targets),
            "architectures": list(self.architectures),
            "required_flavors": list(self.required_flavors),
            "required_options": [
                {"key": key, "value": value} for key, value in self.required_options
            ],
            "output_variants": list(self.output_variants),
        }

    @classmethod
    def from_dict(cls, value: Any) -> RetainedUnitCondition:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "targets",
            "architectures",
            "required_flavors",
            "required_options",
            "output_variants",
        }:
            raise ValueError("Invalid retained unit condition fields")
        if value["schema"] != RETAINED_UNIT_CONDITION_SCHEMA:
            raise ValueError("Unsupported retained unit condition schema")
        for list_field in (
            "targets",
            "architectures",
            "required_flavors",
            "required_options",
            "output_variants",
        ):
            if not isinstance(value[list_field], list):
                raise ValueError(f"Condition field {list_field!r} must be a list")
        options: list[tuple[str, str]] = []
        for item in value["required_options"]:
            if not isinstance(item, dict) or set(item) != {"key", "value"}:
                raise ValueError("Invalid condition required_options record")
            options.append((item["key"], item["value"]))
        return cls(
            targets=tuple(value["targets"]),
            architectures=tuple(value["architectures"]),
            required_flavors=tuple(value["required_flavors"]),
            required_options=tuple(options),
            output_variants=tuple(value["output_variants"]),
        )


@dataclass(frozen=True, slots=True)
class RetainedCatalogDependency:
    """Explicit conditional dependency edge; never inferred from directory layout."""

    dependency_id: str
    provider: ComponentCoordinate
    kind: RetainedUnitDependencyKind
    condition: RetainedUnitCondition | None = None
    optional: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_text(self.dependency_id, label="dependency_id")
        if not isinstance(self.provider, ComponentCoordinate):
            raise TypeError("Dependency provider must be a ComponentCoordinate")
        if not isinstance(self.kind, RetainedUnitDependencyKind):
            raise TypeError("Dependency kind must be a RetainedUnitDependencyKind")
        if self.condition is not None and not isinstance(
            self.condition, RetainedUnitCondition
        ):
            raise TypeError("Dependency condition must be a RetainedUnitCondition")
        if type(self.optional) is not bool:
            raise TypeError("Dependency optional flag must be boolean")

    def active_for(self, variant: RetainedVariantProfile) -> bool:
        return True if self.condition is None else self.condition.matches(variant)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_CATALOG_DEPENDENCY_SCHEMA,
            "dependency_id": self.dependency_id,
            "provider": self.provider.to_dict(),
            "kind": self.kind.value,
            "condition": None if self.condition is None else self.condition.to_dict(),
            "optional": self.optional,
        }

    @classmethod
    def from_dict(cls, value: Any) -> RetainedCatalogDependency:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "dependency_id",
            "provider",
            "kind",
            "condition",
            "optional",
        }:
            raise ValueError("Invalid retained catalog dependency fields")
        if value["schema"] != RETAINED_CATALOG_DEPENDENCY_SCHEMA:
            raise ValueError("Unsupported retained catalog dependency schema")
        return cls(
            dependency_id=value["dependency_id"],
            provider=ComponentCoordinate.from_dict(value["provider"]),
            kind=RetainedUnitDependencyKind(value["kind"]),
            condition=(
                None
                if value["condition"] is None
                else RetainedUnitCondition.from_dict(value["condition"])
            ),
            optional=value["optional"],
        )


@dataclass(frozen=True, slots=True)
class RetainedCatalogUnit:
    """Canonical retained-tree build unit bound to one registered Component."""

    component: ComponentCoordinate
    authoring_identity: ContentIdentity
    owned_prefixes: tuple[str, ...]
    dependencies: tuple[RetainedCatalogDependency, ...] = ()
    supported_when: RetainedUnitCondition | None = None
    build_command: tuple[str, ...] = ()
    acceptance_command: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.component, ComponentCoordinate) or not isinstance(
            self.authoring_identity, ContentIdentity
        ):
            raise TypeError("RetainedCatalogUnit requires typed Component references")
        if type(self.owned_prefixes) is not tuple or not self.owned_prefixes:
            raise ValueError("RetainedCatalogUnit requires non-empty owned_prefixes")
        for prefix in self.owned_prefixes:
            canonical_relative_posix_path(prefix, label="unit owned prefix")
        if self.owned_prefixes != tuple(sorted(self.owned_prefixes)) or len(
            set(self.owned_prefixes)
        ) != len(self.owned_prefixes):
            raise ValueError("RetainedCatalogUnit owned_prefixes must be unique/sorted")
        if type(self.dependencies) is not tuple or any(
            not isinstance(dep, RetainedCatalogDependency) for dep in self.dependencies
        ):
            raise TypeError("RetainedCatalogUnit dependencies must be typed tuple")
        dep_ids = tuple(dep.dependency_id for dep in self.dependencies)
        if dep_ids != tuple(sorted(dep_ids)) or len(set(dep_ids)) != len(dep_ids):
            raise ValueError("RetainedCatalogUnit dependencies must be unique/sorted")
        if self.supported_when is not None and not isinstance(
            self.supported_when, RetainedUnitCondition
        ):
            raise TypeError("supported_when must be a RetainedUnitCondition")
        _require_command_argv(self.build_command, label="build_command")
        _require_command_argv(self.acceptance_command, label="acceptance_command")

    def is_supported_for(self, variant: RetainedVariantProfile) -> bool:
        return (
            True
            if self.supported_when is None
            else self.supported_when.matches(variant)
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_CATALOG_UNIT_SCHEMA,
            "component": self.component.to_dict(),
            "authoring_identity": self.authoring_identity.to_dict(),
            "owned_prefixes": list(self.owned_prefixes),
            "dependencies": [dep.to_dict() for dep in self.dependencies],
            "supported_when": (
                None if self.supported_when is None else self.supported_when.to_dict()
            ),
            "build_command": list(self.build_command),
            "acceptance_command": list(self.acceptance_command),
        }

    @classmethod
    def from_dict(cls, value: Any) -> RetainedCatalogUnit:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "component",
            "authoring_identity",
            "owned_prefixes",
            "dependencies",
            "supported_when",
            "build_command",
            "acceptance_command",
        }:
            raise ValueError("Invalid retained catalog unit fields")
        if value["schema"] != RETAINED_CATALOG_UNIT_SCHEMA:
            raise ValueError("Unsupported retained catalog unit schema")
        for list_field in (
            "owned_prefixes",
            "dependencies",
            "build_command",
            "acceptance_command",
        ):
            if not isinstance(value[list_field], list):
                raise ValueError(f"Unit field {list_field!r} must be a list")
        return cls(
            component=ComponentCoordinate.from_dict(value["component"]),
            authoring_identity=ContentIdentity.from_dict(value["authoring_identity"]),
            owned_prefixes=tuple(value["owned_prefixes"]),
            dependencies=tuple(
                RetainedCatalogDependency.from_dict(item)
                for item in value["dependencies"]
            ),
            supported_when=(
                None
                if value["supported_when"] is None
                else RetainedUnitCondition.from_dict(value["supported_when"])
            ),
            build_command=tuple(value["build_command"]),
            acceptance_command=tuple(value["acceptance_command"]),
        )


@dataclass(frozen=True, slots=True)
class RetainedCatalogUnitPlan:
    """Planned state and effective input identity of one unit in the catalog."""

    component: ComponentCoordinate
    authoring_identity: ContentIdentity
    state: RetainedUnitLifecycleState
    active_dependencies: tuple[str, ...]
    effective_input_identity: ContentIdentity

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_CATALOG_UNIT_PLAN_SCHEMA,
            "component": self.component.to_dict(),
            "authoring_identity": self.authoring_identity.to_dict(),
            "state": self.state.value,
            "active_dependencies": list(self.active_dependencies),
            "effective_input_identity": self.effective_input_identity.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class RetainedCatalogClosurePlan:
    """Deterministic selective dependency closure across a complete retained catalog."""

    manifest_identity: ContentIdentity
    variant: RetainedVariantProfile
    requested_roots: tuple[ComponentCoordinate, ...]
    selected_order: tuple[ComponentCoordinate, ...]
    units: tuple[RetainedCatalogUnitPlan, ...]

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def unit_plan(self, component_uri: str) -> RetainedCatalogUnitPlan:
        for unit in self.units:
            if unit.component.uri == component_uri:
                return unit
        raise KeyError(component_uri)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_CATALOG_CLOSURE_PLAN_SCHEMA,
            "manifest_identity": self.manifest_identity.to_dict(),
            "variant": self.variant.to_dict(),
            "requested_roots": [item.to_dict() for item in self.requested_roots],
            "selected_order": [item.to_dict() for item in self.selected_order],
            "units": [item.to_dict() for item in self.units],
        }


@dataclass(frozen=True, slots=True)
class RetainedCatalogUnitExecution:
    """Honest lifecycle execution record for one catalog unit."""

    component: ComponentCoordinate
    authoring_identity: ContentIdentity
    state: RetainedUnitLifecycleState
    effective_input_identity: ContentIdentity
    build_exit_code: int | None = None
    acceptance_exit_code: int | None = None
    artifact_digests: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_CATALOG_UNIT_EXECUTION_SCHEMA,
            "component": self.component.to_dict(),
            "authoring_identity": self.authoring_identity.to_dict(),
            "state": self.state.value,
            "effective_input_identity": self.effective_input_identity.to_dict(),
            "build_exit_code": self.build_exit_code,
            "acceptance_exit_code": self.acceptance_exit_code,
            "artifact_digests": [
                {"path": path, "sha256": digest}
                for path, digest in self.artifact_digests
            ],
        }


@dataclass(frozen=True, slots=True)
class RetainedCatalogClosureReport:
    """Whole-catalog report preserving truthful state for every catalog unit."""

    plan_identity: ContentIdentity
    manifest_identity: ContentIdentity
    variant: RetainedVariantProfile
    units: tuple[RetainedCatalogUnitExecution, ...]

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def unit_execution(self, component_uri: str) -> RetainedCatalogUnitExecution:
        for unit in self.units:
            if unit.component.uri == component_uri:
                return unit
        raise KeyError(component_uri)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RETAINED_CATALOG_CLOSURE_REPORT_SCHEMA,
            "plan_identity": self.plan_identity.to_dict(),
            "manifest_identity": self.manifest_identity.to_dict(),
            "variant": self.variant.to_dict(),
            "units": [item.to_dict() for item in self.units],
        }

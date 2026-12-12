"""Typed cache-key contracts for FreeBSD native build units (ADR 0044 / #236).

Keys bind canonical Component authoring, FreeBSD target/architecture/release/ABI,
exact toolchain identity, flavor selectors, build options, and source/dependency
inputs so compatible FreeBSD workers can reuse verified outputs across a shared
HTTP cache without trusting cache availability or unverified bytes.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .identity import ComponentCoordinate, ContentIdentity, canonical_identity

FREEBSD_TOOLCHAIN_IDENTITY_SCHEMA = "literate-ai/freebsd-toolchain-identity@1"
FREEBSD_NATIVE_UNIT_CACHE_INPUT_SCHEMA = "literate-ai/freebsd-native-unit-cache-input@1"
FREEBSD_NATIVE_UNIT_CACHE_KEY_SCHEMA = "literate-ai/freebsd-native-unit-cache-key@1"


def _require_text(value: Any, *, label: str) -> str:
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


def _require_sorted_pairs(value: Any, *, label: str) -> tuple[tuple[str, str], ...]:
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


def _require_sorted_dependencies(
    value: Any, *, label: str
) -> tuple[tuple[str, ContentIdentity], ...]:
    if type(value) is not tuple:
        raise ValueError(f"{label} must be a tuple of (name, ContentIdentity) pairs")
    keys: list[str] = []
    for pair in value:
        if (
            type(pair) is not tuple
            or len(pair) != 2
            or type(pair[0]) is not str
            or not pair[0].strip()
            or not isinstance(pair[1], ContentIdentity)
        ):
            raise ValueError(
                f"{label} entries must be (non-empty str, ContentIdentity) pairs"
            )
        keys.append(pair[0])
    if keys != sorted(keys) or len(set(keys)) != len(keys):
        raise ValueError(f"{label} names must be unique and sorted")
    return value


class FreeBsdNativeUnitKind(StrEnum):
    BUILDWORLD = "buildworld"
    BUILDKERNEL = "buildkernel"
    PORT_ORIGIN = "port-origin"
    RETAINED_UNIT = "retained-unit"


@dataclass(frozen=True, slots=True)
class FreeBsdToolchainIdentity:
    """Exact native FreeBSD toolchain provenance bound into every unit cache key."""

    compiler_family: str
    compiler_version: str
    linker_identity: str
    freebsd_abi: str
    sysroot_identity: ContentIdentity
    make_identity: str = "bmake"

    def __post_init__(self) -> None:
        _require_text(self.compiler_family, label="compiler_family")
        _require_text(self.compiler_version, label="compiler_version")
        _require_text(self.linker_identity, label="linker_identity")
        _require_text(self.freebsd_abi, label="freebsd_abi")
        _require_text(self.make_identity, label="make_identity")
        if not isinstance(self.sysroot_identity, ContentIdentity):
            raise TypeError("sysroot_identity must be a ContentIdentity")

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": FREEBSD_TOOLCHAIN_IDENTITY_SCHEMA,
            "compiler_family": self.compiler_family,
            "compiler_version": self.compiler_version,
            "linker_identity": self.linker_identity,
            "freebsd_abi": self.freebsd_abi,
            "sysroot_identity": self.sysroot_identity.to_dict(),
            "make_identity": self.make_identity,
        }

    @classmethod
    def from_dict(cls, value: Any) -> FreeBsdToolchainIdentity:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "compiler_family",
            "compiler_version",
            "linker_identity",
            "freebsd_abi",
            "sysroot_identity",
            "make_identity",
        }:
            raise ValueError("Invalid FreeBSD toolchain identity fields")
        if value["schema"] != FREEBSD_TOOLCHAIN_IDENTITY_SCHEMA:
            raise ValueError("Unsupported FreeBSD toolchain identity schema")
        return cls(
            compiler_family=value["compiler_family"],
            compiler_version=value["compiler_version"],
            linker_identity=value["linker_identity"],
            freebsd_abi=value["freebsd_abi"],
            sysroot_identity=ContentIdentity.from_dict(value["sysroot_identity"]),
            make_identity=value["make_identity"],
        )


@dataclass(frozen=True, slots=True)
class FreeBsdNativeUnitCacheInput:
    """Complete deterministic input description for one FreeBSD native unit."""

    unit_kind: FreeBsdNativeUnitKind
    component: ComponentCoordinate
    authoring_identity: ContentIdentity
    target_name: str
    architecture: str
    freebsd_release: str
    toolchain: FreeBsdToolchainIdentity
    unit_identifier: str
    source_input_identity: ContentIdentity
    flavor_selectors: tuple[str, ...] = ()
    dependency_identities: tuple[tuple[str, ContentIdentity], ...] = ()
    build_options: tuple[tuple[str, str], ...] = ()
    output_media_type: str = "application/x-tar+zstd"
    sbom_identity: ContentIdentity | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.unit_kind, FreeBsdNativeUnitKind):
            raise TypeError("unit_kind must be a FreeBsdNativeUnitKind")
        if not isinstance(self.component, ComponentCoordinate):
            raise TypeError("component must be a ComponentCoordinate")
        if not isinstance(self.authoring_identity, ContentIdentity):
            raise TypeError("authoring_identity must be a ContentIdentity")
        _require_text(self.target_name, label="target_name")
        _require_text(self.architecture, label="architecture")
        _require_text(self.freebsd_release, label="freebsd_release")
        if not isinstance(self.toolchain, FreeBsdToolchainIdentity):
            raise TypeError("toolchain must be a FreeBsdToolchainIdentity")
        _require_text(self.unit_identifier, label="unit_identifier")
        if not isinstance(self.source_input_identity, ContentIdentity):
            raise TypeError("source_input_identity must be a ContentIdentity")
        _require_sorted_unique_strings(self.flavor_selectors, label="flavor_selectors")
        _require_sorted_dependencies(
            self.dependency_identities, label="dependency_identities"
        )
        _require_sorted_pairs(self.build_options, label="build_options")
        _require_text(self.output_media_type, label="output_media_type")
        if self.sbom_identity is not None and not isinstance(
            self.sbom_identity, ContentIdentity
        ):
            raise TypeError("sbom_identity must be a ContentIdentity or None")

    @property
    def target_identity(self) -> ContentIdentity:
        return canonical_identity(
            {
                "schema": "literate-ai/freebsd-unit-target@1",
                "target_name": self.target_name,
                "architecture": self.architecture,
                "freebsd_release": self.freebsd_release,
            }
        )

    @property
    def abi_identity(self) -> ContentIdentity:
        return canonical_identity(
            {
                "schema": "literate-ai/freebsd-unit-abi@1",
                "freebsd_abi": self.toolchain.freebsd_abi,
                "architecture": self.architecture,
                "freebsd_release": self.freebsd_release,
            }
        )

    @property
    def provider_identity(self) -> ContentIdentity:
        return canonical_identity(
            {
                "schema": "literate-ai/freebsd-unit-provider@1",
                "unit_kind": self.unit_kind.value,
                "component": self.component.uri,
                "unit_identifier": self.unit_identifier,
                "toolchain_identity": self.toolchain.identity.uri,
            }
        )

    @property
    def authority_identities(self) -> tuple[ContentIdentity, ...]:
        items: dict[str, ContentIdentity] = {
            self.authoring_identity.uri: self.authoring_identity,
            self.source_input_identity.uri: self.source_input_identity,
            self.toolchain.identity.uri: self.toolchain.identity,
        }
        for _dep_name, dep_identity in self.dependency_identities:
            items[dep_identity.uri] = dep_identity
        return tuple(items[uri] for uri in sorted(items))

    def cache_key(self) -> FreeBsdNativeUnitCacheKey:
        return FreeBsdNativeUnitCacheKey(
            key_identity=canonical_identity(self.to_dict()),
            unit_kind=self.unit_kind,
            component=self.component,
            unit_identifier=self.unit_identifier,
            target_identity=self.target_identity,
            abi_identity=self.abi_identity,
            provider_identity=self.provider_identity,
            authority_identities=self.authority_identities,
            output_media_type=self.output_media_type,
            sbom_identity=self.sbom_identity,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": FREEBSD_NATIVE_UNIT_CACHE_INPUT_SCHEMA,
            "unit_kind": self.unit_kind.value,
            "component": self.component.to_dict(),
            "authoring_identity": self.authoring_identity.to_dict(),
            "target_name": self.target_name,
            "architecture": self.architecture,
            "freebsd_release": self.freebsd_release,
            "toolchain": self.toolchain.to_dict(),
            "unit_identifier": self.unit_identifier,
            "source_input_identity": self.source_input_identity.to_dict(),
            "flavor_selectors": list(self.flavor_selectors),
            "dependency_identities": [
                {"name": name, "identity": identity.to_dict()}
                for name, identity in self.dependency_identities
            ],
            "build_options": [
                {"key": key, "value": value} for key, value in self.build_options
            ],
            "output_media_type": self.output_media_type,
            "sbom_identity": (
                None if self.sbom_identity is None else self.sbom_identity.to_dict()
            ),
        }

    @classmethod
    def from_dict(cls, value: Any) -> FreeBsdNativeUnitCacheInput:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "unit_kind",
            "component",
            "authoring_identity",
            "target_name",
            "architecture",
            "freebsd_release",
            "toolchain",
            "unit_identifier",
            "source_input_identity",
            "flavor_selectors",
            "dependency_identities",
            "build_options",
            "output_media_type",
            "sbom_identity",
        }:
            raise ValueError("Invalid FreeBSD unit cache input fields")
        if value["schema"] != FREEBSD_NATIVE_UNIT_CACHE_INPUT_SCHEMA:
            raise ValueError("Unsupported FreeBSD unit cache input schema")
        for list_field in (
            "flavor_selectors",
            "dependency_identities",
            "build_options",
        ):
            if not isinstance(value[list_field], list):
                raise ValueError(f"Field {list_field!r} must be a list")
        deps: list[tuple[str, ContentIdentity]] = []
        for item in value["dependency_identities"]:
            if not isinstance(item, dict) or set(item) != {"name", "identity"}:
                raise ValueError("Invalid dependency_identities entry")
            deps.append((item["name"], ContentIdentity.from_dict(item["identity"])))
        opts: list[tuple[str, str]] = []
        for item in value["build_options"]:
            if not isinstance(item, dict) or set(item) != {"key", "value"}:
                raise ValueError("Invalid build_options entry")
            opts.append((item["key"], item["value"]))
        return cls(
            unit_kind=FreeBsdNativeUnitKind(value["unit_kind"]),
            component=ComponentCoordinate.from_dict(value["component"]),
            authoring_identity=ContentIdentity.from_dict(value["authoring_identity"]),
            target_name=value["target_name"],
            architecture=value["architecture"],
            freebsd_release=value["freebsd_release"],
            toolchain=FreeBsdToolchainIdentity.from_dict(value["toolchain"]),
            unit_identifier=value["unit_identifier"],
            source_input_identity=ContentIdentity.from_dict(
                value["source_input_identity"]
            ),
            flavor_selectors=tuple(value["flavor_selectors"]),
            dependency_identities=tuple(deps),
            build_options=tuple(opts),
            output_media_type=value["output_media_type"],
            sbom_identity=(
                None
                if value["sbom_identity"] is None
                else ContentIdentity.from_dict(value["sbom_identity"])
            ),
        )


@dataclass(frozen=True, slots=True)
class FreeBsdNativeUnitCacheKey:
    """Derived exact cache key and expected ADR 0044 manifest authorities."""

    key_identity: ContentIdentity
    unit_kind: FreeBsdNativeUnitKind
    component: ComponentCoordinate
    unit_identifier: str
    target_identity: ContentIdentity
    abi_identity: ContentIdentity
    provider_identity: ContentIdentity
    authority_identities: tuple[ContentIdentity, ...]
    output_media_type: str
    sbom_identity: ContentIdentity | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": FREEBSD_NATIVE_UNIT_CACHE_KEY_SCHEMA,
            "key_identity": self.key_identity.to_dict(),
            "unit_kind": self.unit_kind.value,
            "component": self.component.to_dict(),
            "unit_identifier": self.unit_identifier,
            "target_identity": self.target_identity.to_dict(),
            "abi_identity": self.abi_identity.to_dict(),
            "provider_identity": self.provider_identity.to_dict(),
            "authority_identities": [
                item.to_dict() for item in self.authority_identities
            ],
            "output_media_type": self.output_media_type,
            "sbom_identity": (
                None if self.sbom_identity is None else self.sbom_identity.to_dict()
            ),
        }

    @classmethod
    def from_dict(cls, value: Any) -> FreeBsdNativeUnitCacheKey:
        if not isinstance(value, dict) or set(value) != {
            "schema",
            "key_identity",
            "unit_kind",
            "component",
            "unit_identifier",
            "target_identity",
            "abi_identity",
            "provider_identity",
            "authority_identities",
            "output_media_type",
            "sbom_identity",
        }:
            raise ValueError("Invalid FreeBSD unit cache key fields")
        if value["schema"] != FREEBSD_NATIVE_UNIT_CACHE_KEY_SCHEMA:
            raise ValueError("Unsupported FreeBSD unit cache key schema")
        if not isinstance(value["authority_identities"], list):
            raise ValueError("authority_identities must be a list")
        return cls(
            key_identity=ContentIdentity.from_dict(value["key_identity"]),
            unit_kind=FreeBsdNativeUnitKind(value["unit_kind"]),
            component=ComponentCoordinate.from_dict(value["component"]),
            unit_identifier=value["unit_identifier"],
            target_identity=ContentIdentity.from_dict(value["target_identity"]),
            abi_identity=ContentIdentity.from_dict(value["abi_identity"]),
            provider_identity=ContentIdentity.from_dict(value["provider_identity"]),
            authority_identities=tuple(
                ContentIdentity.from_dict(item)
                for item in value["authority_identities"]
            ),
            output_media_type=value["output_media_type"],
            sbom_identity=(
                None
                if value["sbom_identity"] is None
                else ContentIdentity.from_dict(value["sbom_identity"])
            ),
        )

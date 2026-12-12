"""Versioned retained Cargo binary replacement contracts; never live authority.

A retained binary crate cannot be represented as a library export: consumers
launch a separate executable rather than linking a Rust library. These contracts
bind exact executable products, target transfers (preserving remaining libraries
or sibling binaries), explicit non-ambient invocation mappings, prospective Cargo
workspace edits, test coverage accounting, source retirement, and admission
receipts without modifying any existing retained-library contract.

Parsing any record here performs no I/O and grants no qualification, execution,
materialization, retirement, or admission authority.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, ClassVar

from ._validation import contract_fields, fail, fields, list_value, string_value
from .blobs import BlobRef
from .cargo_workspace import CargoWorkspaceExpectation
from .executable_components.artifacts import (
    ArtifactBuildGraph,
    ArtifactExport,
    ExactLinkPlan,
)
from .executable_components.interfaces import CompatibilityPromise
from .identity import ContentIdentity, canonical_identity
from .paths import canonical_relative_posix_path, canonical_relative_posix_paths
from .retained_cargo import CargoManifestChange
from .retained_libraries import RetainedLibraryGatePolicy
from .versioning import semantic_version

RETAINED_BINARY_PRODUCT_SCHEMA = "literate-ai/retained-binary-product@1"
RETAINED_BINARY_EXPORT_SET_SCHEMA = "literate-ai/retained-binary-export-set@1"
RETAINED_BINARY_INVOCATION_SCHEMA = "literate-ai/retained-binary-invocation-mapping@1"
RETAINED_BINARY_TRANSFER_SCHEMA = "literate-ai/retained-binary-target-transfer@1"
RETAINED_BINARY_TEST_ACCOUNTING_SCHEMA = (
    "literate-ai/retained-cargo-binary-test-accounting@1"
)
RETAINED_CARGO_BINARY_PLAN_SCHEMA = "literate-ai/retained-cargo-binary-workspace-plan@1"
RETAINED_CARGO_BINARY_BINDING_SCHEMA = "literate-ai/retained-cargo-binary-binding@1"
RETAINED_CARGO_BINARY_RETIREMENT_SCHEMA = (
    "literate-ai/retained-cargo-binary-source-retirement@1"
)
RETAINED_CARGO_BINARY_RECEIPT_SCHEMA = (
    "literate-ai/retained-cargo-binary-admission-receipt@1"
)

INVOCATION_MODES = frozenset({"named-env-var", "private-search-dir"})
_ENV_VAR_PATTERN = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_TARGET_TRIPLE_PATTERN = re.compile(r"^[a-z0-9_]+-[a-z0-9_]+-[a-z0-9_-]+$")
_BASENAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CARGO_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_STORE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

_FORBIDDEN_NAMED_ENV_VARS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "HOME",
        "USER",
        "SHELL",
        "PWD",
        "TMPDIR",
        "TEMP",
        "TMP",
        "CARGO",
        "RUSTC",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "COMSPEC",
        "SYSTEMROOT",
    }
)
_SECRET_NAME_FRAGMENTS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH_HEADER",
)


def _check_non_secret_env_var(
    name: str, label: str, *, allow_path: bool = False
) -> str:
    if not isinstance(name, str) or _ENV_VAR_PATTERN.fullmatch(name) is None:
        fail(label, "requires a bounded uppercase environment variable name")
    if name in _FORBIDDEN_NAMED_ENV_VARS and not (allow_path and name == "PATH"):
        fail(label, f"environment variable {name!r} is reserved or unsafe")
    if any(fragment in name for fragment in _SECRET_NAME_FRAGMENTS):
        fail(label, f"environment variable {name!r} must be a non-secret name")
    return name


def _check_target_triple(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 128
        or _TARGET_TRIPLE_PATTERN.fullmatch(value) is None
    ):
        fail(label, "requires a canonical Rust target triple")
    return value


def is_windows_target_triple(target_triple: str) -> bool:
    return "-windows-" in target_triple


def _check_basename_for_target(basename: str, target_triple: str, label: str) -> str:
    if (
        not isinstance(basename, str)
        or _BASENAME_PATTERN.fullmatch(basename) is None
        or basename in {".", ".."}
    ):
        fail(label, "requires a portable executable basename without path separators")
    if is_windows_target_triple(target_triple) and not basename.lower().endswith(
        ".exe"
    ):
        fail(label, "Windows target executable basename must end with '.exe'")
    if not is_windows_target_triple(target_triple) and basename.lower().endswith(
        ".exe"
    ):
        fail(label, "POSIX target executable basename must not end with '.exe'")
    return basename


def _check_sorted_unique_strings(
    values: Any,
    label: str,
    *,
    max_items: int,
    allow_empty: bool = True,
    max_length: int = 256,
    pattern: re.Pattern[str] | None = None,
) -> tuple[str, ...]:
    if not isinstance(values, tuple):
        fail(label, "requires a tuple of strings")
    if len(values) > max_items or (not allow_empty and not values):
        fail(label, f"requires {'0' if allow_empty else '1'}..{max_items} items")
    for item in values:
        string_value(item, label, max_length=max_length)
        if any(ord(ch) < 32 for ch in item):
            fail(label, "must contain printable strings")
        if pattern is not None and pattern.fullmatch(item) is None:
            fail(label, f"invalid identifier {item!r}")
    if values != tuple(sorted(set(values))):
        fail(label, "must be unique and canonically sorted")
    return values


@dataclass(frozen=True, slots=True)
class RetainedBinaryProduct:
    """One qualified executable export and its native packaging metadata."""

    artifact_export: ArtifactExport
    package_name: str
    binary_target_name: str
    deployment_unit: str
    executable_relative_path: str
    target_triple: str
    protocol: str
    surface_version: str
    compatibility: CompatibilityPromise
    runtime_companion_paths: tuple[str, ...] = ()

    SCHEMA: ClassVar[str] = RETAINED_BINARY_PRODUCT_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedBinaryProduct"
        if not isinstance(self.artifact_export, ArtifactExport):
            fail(f"{label}.artifact_export", "requires a typed ArtifactExport")
        if self.artifact_export.role != "executable":
            fail(
                f"{label}.artifact_export.role",
                "retained binary product requires role == 'executable'",
            )
        for attr in ("package_name", "binary_target_name", "deployment_unit"):
            val = getattr(self, attr)
            if not isinstance(val, str) or _CARGO_NAME_PATTERN.fullmatch(val) is None:
                fail(f"{label}.{attr}", "requires a valid portable identifier")
        _check_target_triple(self.target_triple, f"{label}.target_triple")
        exe_path = canonical_relative_posix_path(
            self.executable_relative_path, label=f"{label}.executable_relative_path"
        )
        if len(self.executable_relative_path) > 128:
            fail(f"{label}.executable_relative_path", "path is too long")
        _check_basename_for_target(
            exe_path.name,
            self.target_triple,
            f"{label}.executable_relative_path",
        )
        string_value(self.protocol, f"{label}.protocol", max_length=64)
        if (
            any(ord(ch) < 32 for ch in self.protocol)
            or self.protocol.strip() != self.protocol
        ):
            fail(f"{label}.protocol", "requires a printable protocol tag")
        semantic_version(self.surface_version, f"{label}.surface_version")
        if not isinstance(self.compatibility, CompatibilityPromise):
            fail(f"{label}.compatibility", "requires a CompatibilityPromise")
        if (
            not isinstance(self.runtime_companion_paths, tuple)
            or len(self.runtime_companion_paths) > 256
        ):
            fail(f"{label}.runtime_companion_paths", "requires 0..256 relative paths")
        if self.runtime_companion_paths:
            canonical_relative_posix_paths(
                self.runtime_companion_paths, label=f"{label}.runtime_companion_paths"
            )
            if self.runtime_companion_paths != tuple(
                sorted(set(self.runtime_companion_paths))
            ):
                fail(
                    f"{label}.runtime_companion_paths",
                    "must be unique and canonically sorted",
                )
            if self.executable_relative_path in self.runtime_companion_paths:
                fail(
                    f"{label}.runtime_companion_paths",
                    "must not repeat executable_relative_path",
                )

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "artifact_export": self.artifact_export.to_dict(),
            "package_name": self.package_name,
            "binary_target_name": self.binary_target_name,
            "deployment_unit": self.deployment_unit,
            "executable_relative_path": self.executable_relative_path,
            "target_triple": self.target_triple,
            "protocol": self.protocol,
            "surface_version": self.surface_version,
            "compatibility": self.compatibility.to_dict(),
            "runtime_companion_paths": list(self.runtime_companion_paths),
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedBinaryProduct"
    ) -> RetainedBinaryProduct:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "artifact_export",
                    "package_name",
                    "binary_target_name",
                    "deployment_unit",
                    "executable_relative_path",
                    "target_triple",
                    "protocol",
                    "surface_version",
                    "compatibility",
                }
            ),
            optional=frozenset({"runtime_companion_paths"}),
        )
        return cls(
            artifact_export=ArtifactExport.from_dict(data["artifact_export"]),
            package_name=data["package_name"],
            binary_target_name=data["binary_target_name"],
            deployment_unit=data["deployment_unit"],
            executable_relative_path=data["executable_relative_path"],
            target_triple=data["target_triple"],
            protocol=data["protocol"],
            surface_version=data["surface_version"],
            compatibility=CompatibilityPromise.from_dict(
                data["compatibility"], path=f"{path}.compatibility"
            ),
            runtime_companion_paths=tuple(
                list_value(
                    data.get("runtime_companion_paths", []),
                    f"{path}.runtime_companion_paths",
                )
            ),
        )


@dataclass(frozen=True, slots=True)
class RetainedBinaryExportSet:
    """Closed set of qualified executable exports; strictly disjoint from libraries."""

    graph: ArtifactBuildGraph
    link_plan_identity: ContentIdentity
    binaries: tuple[RetainedBinaryProduct, ...]

    SCHEMA: ClassVar[str] = RETAINED_BINARY_EXPORT_SET_SCHEMA
    MAX_BINARIES: ClassVar[int] = 256

    def __post_init__(self) -> None:
        label = "RetainedBinaryExportSet"
        if not isinstance(self.graph, ArtifactBuildGraph):
            fail(f"{label}.graph", "requires an ArtifactBuildGraph")
        if not isinstance(self.link_plan_identity, ContentIdentity):
            fail(f"{label}.link_plan_identity", "requires a ContentIdentity")
        if (
            not isinstance(self.binaries, tuple)
            or not 1 <= len(self.binaries) <= self.MAX_BINARIES
            or any(
                not isinstance(item, RetainedBinaryProduct) for item in self.binaries
            )
        ):
            fail(
                f"{label}.binaries", "requires 1..256 typed RetainedBinaryProduct items"
            )
        keys = tuple(item.artifact_export.identity.uri for item in self.binaries)
        if keys != tuple(sorted(set(keys))):
            fail(
                f"{label}.binaries", "requires unique products in export identity order"
            )
        exports = {
            item.identity.uri: item
            for manifest in self.graph.manifests
            for item in manifest.exports
        }
        expected = {key for key, item in exports.items() if item.role == "executable"}
        if set(keys) != expected:
            fail(
                f"{label}.binaries",
                "must describe exactly every executable export in the graph",
            )
        if any(
            exports[key] != product.artifact_export
            for key, product in zip(keys, self.binaries, strict=True)
        ):
            fail(f"{label}.binaries", "executable export differs from the graph")
        selected = self.link_plan
        if any(
            exports[root.uri].role != "executable"
            for root in selected.resolved_root_artifact_identities
        ):
            fail(
                f"{label}.link_plan_identity",
                "every selected root must be an executable export",
            )
        # Reject ambiguous deployment units or target collisions
        units = [item.deployment_unit for item in self.binaries]
        if len(set(units)) != len(units):
            fail(f"{label}.binaries", "ambiguous duplicate deployment_unit")
        targets = [
            (item.package_name, item.binary_target_name) for item in self.binaries
        ]
        if len(set(targets)) != len(targets):
            fail(f"{label}.binaries", "duplicate (package_name, binary_target_name)")

    @property
    def link_plan(self) -> ExactLinkPlan:
        for plan in self.graph.link_plans:
            if plan.identity == self.link_plan_identity:
                return plan
        fail("RetainedBinaryExportSet.link_plan_identity", "link plan not in graph")

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "graph": self.graph.to_dict(),
            "link_plan_identity": self.link_plan_identity.to_dict(),
            "binaries": [item.to_dict() for item in self.binaries],
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedBinaryExportSet"
    ) -> RetainedBinaryExportSet:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset({"graph", "link_plan_identity", "binaries"}),
        )
        raw_binaries = list_value(data["binaries"], f"{path}.binaries")
        if not 1 <= len(raw_binaries) <= cls.MAX_BINARIES:
            fail(f"{path}.binaries", "requires 1..256 binary products")
        return cls(
            graph=ArtifactBuildGraph.from_dict(data["graph"]),
            link_plan_identity=ContentIdentity.from_dict(
                data["link_plan_identity"], path=f"{path}.link_plan_identity"
            ),
            binaries=tuple(
                RetainedBinaryProduct.from_dict(item, path=f"{path}.binaries[{idx}]")
                for idx, item in enumerate(raw_binaries)
            ),
        )


@dataclass(frozen=True, slots=True)
class RetainedBinaryInvocationMapping:
    """Explicit non-ambient executable lookup binding for consumer gates.

    Supports exactly two modes:
    - ``named-env-var``: passes the verified materialized executable path in an
      explicitly named non-secret consumer environment variable.
    - ``private-search-dir``: exposes the verified materialized executable under
      its exact declared basename inside a bounded private bin directory under
      the reserved disposable root, passed via ``directory_variable``.
    """

    binary_export_identity: ContentIdentity
    mode: str
    declared_basename: str
    variable_name: str | None = None
    directory_variable: str | None = None
    private_dir_subpath: str | None = None

    SCHEMA: ClassVar[str] = RETAINED_BINARY_INVOCATION_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedBinaryInvocationMapping"
        if not isinstance(self.binary_export_identity, ContentIdentity):
            fail(f"{label}.binary_export_identity", "requires a ContentIdentity")
        if self.mode not in INVOCATION_MODES:
            fail(f"{label}.mode", f"must be one of {sorted(INVOCATION_MODES)}")
        if (
            not isinstance(self.declared_basename, str)
            or _BASENAME_PATTERN.fullmatch(self.declared_basename) is None
            or self.declared_basename in {".", ".."}
        ):
            fail(
                f"{label}.declared_basename",
                "requires a portable executable basename without path separators",
            )
        if self.mode == "named-env-var":
            if self.variable_name is None:
                fail(f"{label}.variable_name", "required for mode 'named-env-var'")
            _check_non_secret_env_var(
                self.variable_name, f"{label}.variable_name", allow_path=False
            )
            if (
                self.directory_variable is not None
                or self.private_dir_subpath is not None
            ):
                fail(
                    label,
                    "named-env-var mode must not set directory_variable or "
                    "private_dir_subpath",
                )
        else:
            if self.variable_name is not None:
                fail(label, "private-search-dir mode must not set variable_name")
            if self.directory_variable is None or self.private_dir_subpath is None:
                fail(
                    label,
                    "private-search-dir mode requires directory_variable and "
                    "private_dir_subpath",
                )
            _check_non_secret_env_var(
                self.directory_variable,
                f"{label}.directory_variable",
                allow_path=True,
            )
            canonical_relative_posix_path(
                self.private_dir_subpath, label=f"{label}.private_dir_subpath"
            )
            if len(self.private_dir_subpath) > 64:
                fail(f"{label}.private_dir_subpath", "path is too long")

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "schema": self.SCHEMA,
            "binary_export_identity": self.binary_export_identity.to_dict(),
            "mode": self.mode,
            "declared_basename": self.declared_basename,
        }
        if self.variable_name is not None:
            doc["variable_name"] = self.variable_name
        if self.directory_variable is not None:
            doc["directory_variable"] = self.directory_variable
        if self.private_dir_subpath is not None:
            doc["private_dir_subpath"] = self.private_dir_subpath
        return doc

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedBinaryInvocationMapping"
    ) -> RetainedBinaryInvocationMapping:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset({"binary_export_identity", "mode", "declared_basename"}),
            optional=frozenset(
                {"variable_name", "directory_variable", "private_dir_subpath"}
            ),
        )
        return cls(
            binary_export_identity=ContentIdentity.from_dict(
                data["binary_export_identity"], path=f"{path}.binary_export_identity"
            ),
            mode=data["mode"],
            declared_basename=data["declared_basename"],
            variable_name=data.get("variable_name"),
            directory_variable=data.get("directory_variable"),
            private_dir_subpath=data.get("private_dir_subpath"),
        )


@dataclass(frozen=True, slots=True)
class RetainedBinaryTargetTransfer:
    """Explicit target transfer for one Cargo package (whole or partial).

    Refuses whole-package retirement whenever any library, sibling binary,
    test, example, bench, or build-script target still remains in the package.
    """

    package_name: str
    package_manifest_path: str
    affected_binary_targets: tuple[str, ...]
    remaining_binary_targets: tuple[str, ...] = ()
    remaining_library_target: bool = False
    remaining_other_targets: tuple[str, ...] = ()
    retire_whole_package: bool = True

    SCHEMA: ClassVar[str] = RETAINED_BINARY_TRANSFER_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedBinaryTargetTransfer"
        if (
            not isinstance(self.package_name, str)
            or _CARGO_NAME_PATTERN.fullmatch(self.package_name) is None
        ):
            fail(f"{label}.package_name", "requires a valid Cargo package name")
        manifest = canonical_relative_posix_path(
            self.package_manifest_path, label=f"{label}.package_manifest_path"
        )
        if len(self.package_manifest_path) > 128 or manifest.name != "Cargo.toml":
            fail(
                f"{label}.package_manifest_path",
                "requires a short Cargo.toml relative path",
            )
        _check_sorted_unique_strings(
            self.affected_binary_targets,
            f"{label}.affected_binary_targets",
            max_items=64,
            allow_empty=False,
            max_length=128,
            pattern=_CARGO_NAME_PATTERN,
        )
        _check_sorted_unique_strings(
            self.remaining_binary_targets,
            f"{label}.remaining_binary_targets",
            max_items=64,
            allow_empty=True,
            max_length=128,
            pattern=_CARGO_NAME_PATTERN,
        )
        if set(self.affected_binary_targets) & set(self.remaining_binary_targets):
            fail(
                label,
                "affected_binary_targets and remaining_binary_targets must be disjoint",
            )
        if type(self.remaining_library_target) is not bool:
            fail(f"{label}.remaining_library_target", "must be a boolean")
        _check_sorted_unique_strings(
            self.remaining_other_targets,
            f"{label}.remaining_other_targets",
            max_items=128,
            allow_empty=True,
            max_length=128,
        )
        if type(self.retire_whole_package) is not bool:
            fail(f"{label}.retire_whole_package", "must be a boolean")
        has_remaining = bool(
            self.remaining_binary_targets
            or self.remaining_library_target
            or self.remaining_other_targets
        )
        if self.retire_whole_package and has_remaining:
            fail(
                label,
                "cannot retire whole package while library, sibling binary, or "
                "other targets remain",
            )
        if not self.retire_whole_package and not has_remaining:
            fail(
                label,
                "partial package transfer must declare at least one remaining "
                "library, binary, or other target",
            )

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "package_name": self.package_name,
            "package_manifest_path": self.package_manifest_path,
            "affected_binary_targets": list(self.affected_binary_targets),
            "remaining_binary_targets": list(self.remaining_binary_targets),
            "remaining_library_target": self.remaining_library_target,
            "remaining_other_targets": list(self.remaining_other_targets),
            "retire_whole_package": self.retire_whole_package,
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedBinaryTargetTransfer"
    ) -> RetainedBinaryTargetTransfer:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "package_name",
                    "package_manifest_path",
                    "affected_binary_targets",
                    "retire_whole_package",
                }
            ),
            optional=frozenset(
                {
                    "remaining_binary_targets",
                    "remaining_library_target",
                    "remaining_other_targets",
                }
            ),
        )
        return cls(
            package_name=data["package_name"],
            package_manifest_path=data["package_manifest_path"],
            affected_binary_targets=tuple(
                list_value(
                    data["affected_binary_targets"],
                    f"{path}.affected_binary_targets",
                )
            ),
            remaining_binary_targets=tuple(
                list_value(
                    data.get("remaining_binary_targets", []),
                    f"{path}.remaining_binary_targets",
                )
            ),
            remaining_library_target=data.get("remaining_library_target", False),
            remaining_other_targets=tuple(
                list_value(
                    data.get("remaining_other_targets", []),
                    f"{path}.remaining_other_targets",
                )
            ),
            retire_whole_package=data["retire_whole_package"],
        )


@dataclass(frozen=True, slots=True)
class RetainedCargoBinaryTestAccounting:
    """Explicit test coverage accounting across binary retirement.

    Retirement must not silently drop coverage: retired provider tests must be
    backed by independently qualified native provider acceptance identities, and
    at least one consumer test must continue exercising the bound executable.
    """

    retired_provider_tests: tuple[str, ...]
    native_provider_acceptance_identities: tuple[ContentIdentity, ...]
    remaining_consumer_tests: tuple[str, ...]

    SCHEMA: ClassVar[str] = RETAINED_BINARY_TEST_ACCOUNTING_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedCargoBinaryTestAccounting"
        _check_sorted_unique_strings(
            self.retired_provider_tests,
            f"{label}.retired_provider_tests",
            max_items=512,
            allow_empty=True,
            max_length=256,
        )
        _check_sorted_unique_strings(
            self.remaining_consumer_tests,
            f"{label}.remaining_consumer_tests",
            max_items=512,
            allow_empty=False,
            max_length=256,
        )
        if set(self.retired_provider_tests) & set(self.remaining_consumer_tests):
            fail(
                label,
                "retired_provider_tests and remaining_consumer_tests must be disjoint",
            )
        if (
            not isinstance(self.native_provider_acceptance_identities, tuple)
            or len(self.native_provider_acceptance_identities) > 128
            or any(
                not isinstance(item, ContentIdentity)
                for item in self.native_provider_acceptance_identities
            )
        ):
            fail(
                f"{label}.native_provider_acceptance_identities",
                "requires 0..128 ContentIdentity items",
            )
        uris = tuple(item.uri for item in self.native_provider_acceptance_identities)
        if uris != tuple(sorted(set(uris))):
            fail(
                f"{label}.native_provider_acceptance_identities",
                "must be unique and canonically sorted",
            )
        if (
            self.retired_provider_tests
            and not self.native_provider_acceptance_identities
        ):
            fail(
                label,
                "retiring provider tests requires independently qualified native "
                "provider acceptance identities",
            )

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "retired_provider_tests": list(self.retired_provider_tests),
            "native_provider_acceptance_identities": [
                item.to_dict() for item in self.native_provider_acceptance_identities
            ],
            "remaining_consumer_tests": list(self.remaining_consumer_tests),
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedCargoBinaryTestAccounting"
    ) -> RetainedCargoBinaryTestAccounting:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "retired_provider_tests",
                    "native_provider_acceptance_identities",
                    "remaining_consumer_tests",
                }
            ),
        )
        raw_ids = list_value(
            data["native_provider_acceptance_identities"],
            f"{path}.native_provider_acceptance_identities",
        )
        return cls(
            retired_provider_tests=tuple(
                list_value(
                    data["retired_provider_tests"], f"{path}.retired_provider_tests"
                )
            ),
            native_provider_acceptance_identities=tuple(
                ContentIdentity.from_dict(
                    item, path=f"{path}.native_provider_acceptance_identities[{idx}]"
                )
                for idx, item in enumerate(raw_ids)
            ),
            remaining_consumer_tests=tuple(
                list_value(
                    data["remaining_consumer_tests"], f"{path}.remaining_consumer_tests"
                )
            ),
        )


@dataclass(frozen=True, slots=True)
class RetainedCargoBinaryWorkspacePlan:
    """Reviewed prospective Cargo workspace state for binary crate replacement."""

    importer_project_id: str
    workspace_root: str
    disposable_root: str
    cargo_identity: ContentIdentity
    rustc_identity: ContentIdentity
    target_triple: str
    transfers: tuple[RetainedBinaryTargetTransfer, ...]
    manifests: tuple[CargoManifestChange, ...]
    expected_after_graph: CargoWorkspaceExpectation
    removed_workspace_members: tuple[str, ...]
    removed_default_members: tuple[str, ...]
    invocation_mappings: tuple[RetainedBinaryInvocationMapping, ...]
    gate_policy: RetainedLibraryGatePolicy
    test_accounting: RetainedCargoBinaryTestAccounting

    SCHEMA: ClassVar[str] = RETAINED_CARGO_BINARY_PLAN_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedCargoBinaryWorkspacePlan"
        string_value(
            self.importer_project_id, f"{label}.importer_project_id", max_length=256
        )
        if any(ord(ch) < 32 for ch in self.importer_project_id):
            fail(f"{label}.importer_project_id", "must be printable")
        if self.workspace_root != ".":
            canonical_relative_posix_path(
                self.workspace_root, label=f"{label}.workspace_root"
            )
        string_value(self.workspace_root, f"{label}.workspace_root", max_length=128)
        canonical_relative_posix_path(
            self.disposable_root, label=f"{label}.disposable_root"
        )
        if len(self.disposable_root) > 64:
            fail(
                f"{label}.disposable_root", "requires a short reserved disposable root"
            )
        if not isinstance(self.cargo_identity, ContentIdentity) or not isinstance(
            self.rustc_identity, ContentIdentity
        ):
            fail(label, "requires typed cargo_identity and rustc_identity")
        _check_target_triple(self.target_triple, f"{label}.target_triple")
        if (
            not isinstance(self.transfers, tuple)
            or not 1 <= len(self.transfers) <= 64
            or any(
                not isinstance(item, RetainedBinaryTargetTransfer)
                for item in self.transfers
            )
        ):
            fail(
                f"{label}.transfers",
                "requires 1..64 RetainedBinaryTargetTransfer items",
            )
        pkg_names = tuple(item.package_name for item in self.transfers)
        if pkg_names != tuple(sorted(set(pkg_names))):
            fail(
                f"{label}.transfers", "requires unique transfers sorted by package_name"
            )
        if (
            not isinstance(self.manifests, tuple)
            or not 1 <= len(self.manifests) <= 4096
            or any(not isinstance(item, CargoManifestChange) for item in self.manifests)
        ):
            fail(f"{label}.manifests", "requires 1..4096 CargoManifestChange items")
        manifest_paths = tuple(item.path for item in self.manifests)
        if manifest_paths != tuple(sorted(set(manifest_paths))):
            fail(f"{label}.manifests", "requires unique manifests in sorted path order")
        if not isinstance(self.expected_after_graph, CargoWorkspaceExpectation):
            fail(
                f"{label}.expected_after_graph",
                "requires a CargoWorkspaceExpectation",
            )
        _check_sorted_unique_strings(
            self.removed_workspace_members,
            f"{label}.removed_workspace_members",
            max_items=256,
            allow_empty=True,
            max_length=128,
        )
        _check_sorted_unique_strings(
            self.removed_default_members,
            f"{label}.removed_default_members",
            max_items=256,
            allow_empty=True,
            max_length=128,
        )
        if (
            not isinstance(self.invocation_mappings, tuple)
            or not 1 <= len(self.invocation_mappings) <= 64
            or any(
                not isinstance(item, RetainedBinaryInvocationMapping)
                for item in self.invocation_mappings
            )
        ):
            fail(
                f"{label}.invocation_mappings",
                "requires 1..64 RetainedBinaryInvocationMapping items",
            )
        export_ids = tuple(
            item.binary_export_identity.uri for item in self.invocation_mappings
        )
        if export_ids != tuple(sorted(set(export_ids))):
            fail(
                f"{label}.invocation_mappings",
                "requires unique binary_export_identity in sorted order",
            )
        seen_vars: set[str] = set()
        seen_private_basenames: dict[str, set[str]] = {}
        for mapping in self.invocation_mappings:
            _check_basename_for_target(
                mapping.declared_basename,
                self.target_triple,
                f"{label}.invocation_mappings.declared_basename",
            )
            if mapping.mode == "named-env-var":
                assert mapping.variable_name is not None
                if mapping.variable_name in seen_vars:
                    fail(
                        f"{label}.invocation_mappings",
                        f"duplicate environment variable {mapping.variable_name!r}",
                    )
                seen_vars.add(mapping.variable_name)
            else:
                assert mapping.private_dir_subpath is not None
                bucket = seen_private_basenames.setdefault(
                    mapping.private_dir_subpath, set()
                )
                folded = mapping.declared_basename.casefold()
                if folded in bucket:
                    fail(
                        f"{label}.invocation_mappings",
                        "duplicate executable basename "
                        f"{mapping.declared_basename!r} in private search dir",
                    )
                bucket.add(folded)
        if not isinstance(self.gate_policy, RetainedLibraryGatePolicy):
            fail(f"{label}.gate_policy", "requires a RetainedLibraryGatePolicy")
        if self.gate_policy.importer_project_id != self.importer_project_id:
            fail(f"{label}.gate_policy", "importer_project_id mismatch")
        if not isinstance(self.test_accounting, RetainedCargoBinaryTestAccounting):
            fail(
                f"{label}.test_accounting",
                "requires a RetainedCargoBinaryTestAccounting",
            )
        # Disposable root must not overlap any manifest path
        disp = PurePosixPath(self.disposable_root)
        ws = PurePosixPath(self.workspace_root)
        for item in self.manifests:
            full_manifest = (
                PurePosixPath(item.path)
                if self.workspace_root == "."
                else ws / item.path
            )
            if full_manifest.is_relative_to(disp) or disp.is_relative_to(full_manifest):
                fail(
                    f"{label}.disposable_root",
                    "disposable_root must not overlap any Cargo manifest",
                )

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "importer_project_id": self.importer_project_id,
            "workspace_root": self.workspace_root,
            "disposable_root": self.disposable_root,
            "cargo_identity": self.cargo_identity.to_dict(),
            "rustc_identity": self.rustc_identity.to_dict(),
            "target_triple": self.target_triple,
            "transfers": [item.to_dict() for item in self.transfers],
            "manifests": [item.to_dict() for item in self.manifests],
            "expected_after_graph": self.expected_after_graph.to_dict(),
            "removed_workspace_members": list(self.removed_workspace_members),
            "removed_default_members": list(self.removed_default_members),
            "invocation_mappings": [
                item.to_dict() for item in self.invocation_mappings
            ],
            "gate_policy": self.gate_policy.to_dict(),
            "test_accounting": self.test_accounting.to_dict(),
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedCargoBinaryWorkspacePlan"
    ) -> RetainedCargoBinaryWorkspacePlan:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "importer_project_id",
                    "workspace_root",
                    "disposable_root",
                    "cargo_identity",
                    "rustc_identity",
                    "target_triple",
                    "transfers",
                    "manifests",
                    "expected_after_graph",
                    "removed_workspace_members",
                    "removed_default_members",
                    "invocation_mappings",
                    "gate_policy",
                    "test_accounting",
                }
            ),
        )
        return cls(
            importer_project_id=data["importer_project_id"],
            workspace_root=data["workspace_root"],
            disposable_root=data["disposable_root"],
            cargo_identity=ContentIdentity.from_dict(
                data["cargo_identity"], path=f"{path}.cargo_identity"
            ),
            rustc_identity=ContentIdentity.from_dict(
                data["rustc_identity"], path=f"{path}.rustc_identity"
            ),
            target_triple=data["target_triple"],
            transfers=tuple(
                RetainedBinaryTargetTransfer.from_dict(
                    item, path=f"{path}.transfers[{idx}]"
                )
                for idx, item in enumerate(
                    list_value(data["transfers"], f"{path}.transfers")
                )
            ),
            manifests=tuple(
                CargoManifestChange.from_dict(item)
                for item in list_value(data["manifests"], f"{path}.manifests")
            ),
            expected_after_graph=CargoWorkspaceExpectation.from_dict(
                data["expected_after_graph"]
            ),
            removed_workspace_members=tuple(
                list_value(
                    data["removed_workspace_members"],
                    f"{path}.removed_workspace_members",
                )
            ),
            removed_default_members=tuple(
                list_value(
                    data["removed_default_members"],
                    f"{path}.removed_default_members",
                )
            ),
            invocation_mappings=tuple(
                RetainedBinaryInvocationMapping.from_dict(
                    item, path=f"{path}.invocation_mappings[{idx}]"
                )
                for idx, item in enumerate(
                    list_value(
                        data["invocation_mappings"], f"{path}.invocation_mappings"
                    )
                )
            ),
            gate_policy=RetainedLibraryGatePolicy.from_dict(
                data["gate_policy"], path=f"{path}.gate_policy"
            ),
            test_accounting=RetainedCargoBinaryTestAccounting.from_dict(
                data["test_accounting"], path=f"{path}.test_accounting"
            ),
        )


@dataclass(frozen=True, slots=True)
class RetainedCargoBinaryBinding:
    """Reviewed importer intent binding a qualified native binary export set."""

    importer_project_id: str
    source_store_id: str
    provider_component_revision: ContentIdentity
    qualification_identity: ContentIdentity
    run_identity: ContentIdentity
    verifier_identity: ContentIdentity
    policy_identity: ContentIdentity
    exports: RetainedBinaryExportSet
    workspace_plan: BlobRef
    destinations: tuple[tuple[ContentIdentity, str], ...]

    SCHEMA: ClassVar[str] = RETAINED_CARGO_BINARY_BINDING_SCHEMA
    MAX_DESTINATIONS: ClassVar[int] = 256

    def __post_init__(self) -> None:
        label = "RetainedCargoBinaryBinding"
        string_value(
            self.importer_project_id, f"{label}.importer_project_id", max_length=256
        )
        if any(ord(ch) < 32 for ch in self.importer_project_id):
            fail(f"{label}.importer_project_id", "requires printable project id")
        if (
            not isinstance(self.source_store_id, str)
            or _STORE_ID_PATTERN.fullmatch(self.source_store_id) is None
        ):
            fail(f"{label}.source_store_id", "requires a configured store id")
        for attr in (
            "provider_component_revision",
            "qualification_identity",
            "run_identity",
            "verifier_identity",
            "policy_identity",
        ):
            if not isinstance(getattr(self, attr), ContentIdentity):
                fail(f"{label}.{attr}", "requires a ContentIdentity")
        if type(self.exports) is not RetainedBinaryExportSet:
            fail(f"{label}.exports", "requires a RetainedBinaryExportSet")
        if (
            type(self.workspace_plan) is not BlobRef
            or self.workspace_plan.media_type != "application/json"
            or not 0 < self.workspace_plan.size <= 256 * 1024 * 1024
        ):
            fail(f"{label}.workspace_plan", "requires a bounded JSON BlobRef")
        if (
            not isinstance(self.destinations, tuple)
            or not 1 <= len(self.destinations) <= self.MAX_DESTINATIONS
            or any(
                not isinstance(row, tuple)
                or len(row) != 2
                or not isinstance(row[0], ContentIdentity)
                or not isinstance(row[1], str)
                or len(row[1]) > 128
                for row in self.destinations
            )
        ):
            fail(
                f"{label}.destinations",
                "requires bounded (ContentIdentity, path) pairs",
            )
        identities = tuple(ident.uri for ident, _ in self.destinations)
        expected = {
            export.identity.uri
            for manifest in self.exports.graph.manifests
            for export in manifest.exports
        }
        if identities != tuple(sorted(expected)):
            fail(
                f"{label}.destinations",
                "must name every graph export exactly once in identity order",
            )
        canonical_relative_posix_paths(
            (dest for _, dest in self.destinations), label=f"{label}.destinations"
        )

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "importer_project_id": self.importer_project_id,
            "source_store_id": self.source_store_id,
            "provider_component_revision": self.provider_component_revision.to_dict(),
            "qualification_identity": self.qualification_identity.to_dict(),
            "run_identity": self.run_identity.to_dict(),
            "verifier_identity": self.verifier_identity.to_dict(),
            "policy_identity": self.policy_identity.to_dict(),
            "exports": self.exports.to_dict(),
            "workspace_plan": self.workspace_plan.to_dict(),
            "destinations": [
                {"export_identity": ident.to_dict(), "path": dest}
                for ident, dest in self.destinations
            ],
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedCargoBinaryBinding"
    ) -> RetainedCargoBinaryBinding:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "importer_project_id",
                    "source_store_id",
                    "provider_component_revision",
                    "qualification_identity",
                    "run_identity",
                    "verifier_identity",
                    "policy_identity",
                    "exports",
                    "workspace_plan",
                    "destinations",
                }
            ),
        )
        raw_dests = list_value(data["destinations"], f"{path}.destinations")
        destinations = []
        for idx, row in enumerate(raw_dests):
            entry = fields(
                row,
                path=f"{path}.destinations[{idx}]",
                required=frozenset({"export_identity", "path"}),
            )
            destinations.append(
                (
                    ContentIdentity.from_dict(
                        entry["export_identity"],
                        path=f"{path}.destinations[{idx}].export_identity",
                    ),
                    string_value(
                        entry["path"],
                        f"{path}.destinations[{idx}].path",
                        max_length=128,
                    ),
                )
            )
        return cls(
            importer_project_id=data["importer_project_id"],
            source_store_id=data["source_store_id"],
            provider_component_revision=ContentIdentity.from_dict(
                data["provider_component_revision"],
                path=f"{path}.provider_component_revision",
            ),
            qualification_identity=ContentIdentity.from_dict(
                data["qualification_identity"], path=f"{path}.qualification_identity"
            ),
            run_identity=ContentIdentity.from_dict(
                data["run_identity"], path=f"{path}.run_identity"
            ),
            verifier_identity=ContentIdentity.from_dict(
                data["verifier_identity"], path=f"{path}.verifier_identity"
            ),
            policy_identity=ContentIdentity.from_dict(
                data["policy_identity"], path=f"{path}.policy_identity"
            ),
            exports=RetainedBinaryExportSet.from_dict(
                data["exports"], path=f"{path}.exports"
            ),
            workspace_plan=BlobRef.from_dict(data["workspace_plan"]),
            destinations=tuple(destinations),
        )


@dataclass(frozen=True, slots=True)
class RetainedCargoBinarySourceRetirement:
    """Reviewed source retirement authority for replaced Cargo binary target(s)."""

    importer_project_id: str
    binding_identity: ContentIdentity
    plan_identity: ContentIdentity
    retired_roots: tuple[str, ...]
    journal_root: str

    SCHEMA: ClassVar[str] = RETAINED_CARGO_BINARY_RETIREMENT_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedCargoBinarySourceRetirement"
        string_value(
            self.importer_project_id, f"{label}.importer_project_id", max_length=256
        )
        if not isinstance(self.binding_identity, ContentIdentity) or not isinstance(
            self.plan_identity, ContentIdentity
        ):
            fail(label, "requires typed binding_identity and plan_identity")
        if (
            not isinstance(self.retired_roots, tuple)
            or not 1 <= len(self.retired_roots) <= 256
        ):
            fail(f"{label}.retired_roots", "requires 1..256 relative paths")
        canonical_relative_posix_paths(
            self.retired_roots, label=f"{label}.retired_roots"
        )
        if self.retired_roots != tuple(sorted(set(self.retired_roots))):
            fail(f"{label}.retired_roots", "must be unique and canonically sorted")
        canonical_relative_posix_path(self.journal_root, label=f"{label}.journal_root")
        if len(self.journal_root) > 128:
            fail(f"{label}.journal_root", "path is too long")
        journal = PurePosixPath(self.journal_root)
        for root in self.retired_roots:
            path = PurePosixPath(root)
            if path.is_relative_to(journal) or journal.is_relative_to(path):
                fail(
                    f"{label}.journal_root",
                    "journal_root must not overlap retired_roots",
                )

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "importer_project_id": self.importer_project_id,
            "binding_identity": self.binding_identity.to_dict(),
            "plan_identity": self.plan_identity.to_dict(),
            "retired_roots": list(self.retired_roots),
            "journal_root": self.journal_root,
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedCargoBinarySourceRetirement"
    ) -> RetainedCargoBinarySourceRetirement:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "importer_project_id",
                    "binding_identity",
                    "plan_identity",
                    "retired_roots",
                    "journal_root",
                }
            ),
        )
        return cls(
            importer_project_id=data["importer_project_id"],
            binding_identity=ContentIdentity.from_dict(
                data["binding_identity"], path=f"{path}.binding_identity"
            ),
            plan_identity=ContentIdentity.from_dict(
                data["plan_identity"], path=f"{path}.plan_identity"
            ),
            retired_roots=tuple(
                list_value(data["retired_roots"], f"{path}.retired_roots")
            ),
            journal_root=data["journal_root"],
        )


@dataclass(frozen=True, slots=True)
class RetainedCargoBinaryAdmissionReceipt:
    """Auditable receipt for an admitted retained Cargo binary replacement.

    Reopening an archived receipt proves only its original exact evidence; it
    never restores a retired owner or grants live authority for new admission.
    """

    importer_project_id: str
    binding_identity: ContentIdentity
    plan_identity: ContentIdentity
    qualification_identity: ContentIdentity
    run_identity: ContentIdentity
    verifier_identity: ContentIdentity
    policy_identity: ContentIdentity
    cargo_identity: ContentIdentity
    rustc_identity: ContentIdentity
    target_triple: str
    after_metadata_identity: ContentIdentity
    disposable_materialization_identity: ContentIdentity
    invocation_evidence: tuple[dict[str, Any], ...]
    consumer_gate_observations: tuple[dict[str, Any], ...]
    test_accounting: RetainedCargoBinaryTestAccounting
    retirement_identity: ContentIdentity
    retired_roots: tuple[str, ...]
    outcome: str = "admitted"

    SCHEMA: ClassVar[str] = RETAINED_CARGO_BINARY_RECEIPT_SCHEMA

    def __post_init__(self) -> None:
        label = "RetainedCargoBinaryAdmissionReceipt"
        string_value(
            self.importer_project_id, f"{label}.importer_project_id", max_length=256
        )
        for attr in (
            "binding_identity",
            "plan_identity",
            "qualification_identity",
            "run_identity",
            "verifier_identity",
            "policy_identity",
            "cargo_identity",
            "rustc_identity",
            "after_metadata_identity",
            "disposable_materialization_identity",
            "retirement_identity",
        ):
            if not isinstance(getattr(self, attr), ContentIdentity):
                fail(f"{label}.{attr}", "requires a ContentIdentity")
        _check_target_triple(self.target_triple, f"{label}.target_triple")
        if (
            not isinstance(self.invocation_evidence, tuple)
            or not 1 <= len(self.invocation_evidence) <= 64
            or any(not isinstance(item, dict) for item in self.invocation_evidence)
        ):
            fail(f"{label}.invocation_evidence", "requires 1..64 evidence objects")
        if (
            not isinstance(self.consumer_gate_observations, tuple)
            or not 1 <= len(self.consumer_gate_observations) <= 128
            or any(
                not isinstance(item, dict) for item in self.consumer_gate_observations
            )
        ):
            fail(
                f"{label}.consumer_gate_observations",
                "requires 1..128 gate observation objects",
            )
        if not isinstance(self.test_accounting, RetainedCargoBinaryTestAccounting):
            fail(
                f"{label}.test_accounting", "requires RetainedCargoBinaryTestAccounting"
            )
        canonical_relative_posix_paths(
            self.retired_roots, label=f"{label}.retired_roots"
        )
        if self.retired_roots != tuple(sorted(set(self.retired_roots))):
            fail(f"{label}.retired_roots", "must be unique and canonically sorted")
        if self.outcome != "admitted":
            fail(f"{label}.outcome", "must be 'admitted'")

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "importer_project_id": self.importer_project_id,
            "binding_identity": self.binding_identity.to_dict(),
            "plan_identity": self.plan_identity.to_dict(),
            "qualification_identity": self.qualification_identity.to_dict(),
            "run_identity": self.run_identity.to_dict(),
            "verifier_identity": self.verifier_identity.to_dict(),
            "policy_identity": self.policy_identity.to_dict(),
            "cargo_identity": self.cargo_identity.to_dict(),
            "rustc_identity": self.rustc_identity.to_dict(),
            "target_triple": self.target_triple,
            "after_metadata_identity": self.after_metadata_identity.to_dict(),
            "disposable_materialization_identity": (
                self.disposable_materialization_identity.to_dict()
            ),
            "invocation_evidence": list(self.invocation_evidence),
            "consumer_gate_observations": list(self.consumer_gate_observations),
            "test_accounting": self.test_accounting.to_dict(),
            "retirement_identity": self.retirement_identity.to_dict(),
            "retired_roots": list(self.retired_roots),
            "outcome": self.outcome,
        }

    @classmethod
    def from_dict(
        cls, value: Any, *, path: str = "RetainedCargoBinaryAdmissionReceipt"
    ) -> RetainedCargoBinaryAdmissionReceipt:
        data = contract_fields(
            value,
            path=path,
            schema_uri=cls.SCHEMA,
            required=frozenset(
                {
                    "importer_project_id",
                    "binding_identity",
                    "plan_identity",
                    "qualification_identity",
                    "run_identity",
                    "verifier_identity",
                    "policy_identity",
                    "cargo_identity",
                    "rustc_identity",
                    "target_triple",
                    "after_metadata_identity",
                    "disposable_materialization_identity",
                    "invocation_evidence",
                    "consumer_gate_observations",
                    "test_accounting",
                    "retirement_identity",
                    "retired_roots",
                    "outcome",
                }
            ),
        )
        return cls(
            importer_project_id=data["importer_project_id"],
            binding_identity=ContentIdentity.from_dict(
                data["binding_identity"], path=f"{path}.binding_identity"
            ),
            plan_identity=ContentIdentity.from_dict(
                data["plan_identity"], path=f"{path}.plan_identity"
            ),
            qualification_identity=ContentIdentity.from_dict(
                data["qualification_identity"], path=f"{path}.qualification_identity"
            ),
            run_identity=ContentIdentity.from_dict(
                data["run_identity"], path=f"{path}.run_identity"
            ),
            verifier_identity=ContentIdentity.from_dict(
                data["verifier_identity"], path=f"{path}.verifier_identity"
            ),
            policy_identity=ContentIdentity.from_dict(
                data["policy_identity"], path=f"{path}.policy_identity"
            ),
            cargo_identity=ContentIdentity.from_dict(
                data["cargo_identity"], path=f"{path}.cargo_identity"
            ),
            rustc_identity=ContentIdentity.from_dict(
                data["rustc_identity"], path=f"{path}.rustc_identity"
            ),
            target_triple=data["target_triple"],
            after_metadata_identity=ContentIdentity.from_dict(
                data["after_metadata_identity"], path=f"{path}.after_metadata_identity"
            ),
            disposable_materialization_identity=ContentIdentity.from_dict(
                data["disposable_materialization_identity"],
                path=f"{path}.disposable_materialization_identity",
            ),
            invocation_evidence=tuple(
                list_value(data["invocation_evidence"], f"{path}.invocation_evidence")
            ),
            consumer_gate_observations=tuple(
                list_value(
                    data["consumer_gate_observations"],
                    f"{path}.consumer_gate_observations",
                )
            ),
            test_accounting=RetainedCargoBinaryTestAccounting.from_dict(
                data["test_accounting"], path=f"{path}.test_accounting"
            ),
            retirement_identity=ContentIdentity.from_dict(
                data["retirement_identity"], path=f"{path}.retirement_identity"
            ),
            retired_roots=tuple(
                list_value(data["retired_roots"], f"{path}.retired_roots")
            ),
            outcome=data["outcome"],
        )


__all__ = [
    "INVOCATION_MODES",
    "RETAINED_BINARY_EXPORT_SET_SCHEMA",
    "RETAINED_BINARY_INVOCATION_SCHEMA",
    "RETAINED_BINARY_PRODUCT_SCHEMA",
    "RETAINED_BINARY_TEST_ACCOUNTING_SCHEMA",
    "RETAINED_BINARY_TRANSFER_SCHEMA",
    "RETAINED_CARGO_BINARY_BINDING_SCHEMA",
    "RETAINED_CARGO_BINARY_PLAN_SCHEMA",
    "RETAINED_CARGO_BINARY_RECEIPT_SCHEMA",
    "RETAINED_CARGO_BINARY_RETIREMENT_SCHEMA",
    "RetainedBinaryExportSet",
    "RetainedBinaryInvocationMapping",
    "RetainedBinaryProduct",
    "RetainedBinaryTargetTransfer",
    "RetainedCargoBinaryAdmissionReceipt",
    "RetainedCargoBinaryBinding",
    "RetainedCargoBinarySourceRetirement",
    "RetainedCargoBinaryTestAccounting",
    "RetainedCargoBinaryWorkspacePlan",
    "is_windows_target_triple",
]

"""Prospective workspace verification, disposable materialization, transactional
retirement, consumer execution, and offline reopening for retained Cargo binaries.

None of these functions weaken existing library-only validators, invent ambient
PATH/cache lookups, or accept unverified receipts as live authority.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from literate_ai._filesystem import require_safe_directory
from literate_ai.adapters._processes import run_with_tree_kill
from literate_ai.adapters.cargo_workspace_graph import verify_cargo_workspace_graph
from literate_ai.adapters.directory_artifacts import read_directory_export
from literate_ai.adapters.lifecycle.standard_local import LocalComponentToolBinding
from literate_ai.adapters.retained_cargo_current import _unique_object
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import (
    ContentIdentity,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.retained_cargo import CargoManifestChange
from literate_ai.contracts.retained_cargo_binary import (
    RetainedCargoBinaryAdmissionReceipt,
    RetainedCargoBinaryBinding,
    RetainedCargoBinarySourceRetirement,
    RetainedCargoBinaryWorkspacePlan,
    is_windows_target_triple,
)

_BINARY_CREATION_KEY = object()
_MAX_METADATA_BYTES = 32 * 1024 * 1024
_MAX_GATE_OUTPUT_BYTES = 4 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _blob_matches(data: bytes, ref: BlobRef) -> bool:
    return len(data) == ref.size and _sha256_bytes(data) == ref.digest


def _workspace_dir(root: Path, workspace_root: str) -> Path:
    return root if workspace_root == "." else root / workspace_root


def _resolve_contained(root: Path, relative: str, *, label: str) -> Path:
    base = root.resolve()
    current = base
    for part in PurePosixPath(relative).parts:
        candidate = current / part
        if candidate.is_symlink():
            raise ValueError(f"retained.cargo.binary.symlink-forbidden:{label}")
        current = candidate
    return current


def _file_snapshot(path: Path) -> tuple[str, int, int]:
    """Return (sha256, size, mode) for a verified non-symlink regular file."""
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"retained.cargo.binary.file-invalid:{path.name}")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"retained.cargo.binary.file-not-regular:{path.name}")
    data = path.read_bytes()
    return (_sha256_bytes(data), len(data), stat.S_IMODE(st.st_mode))


def reopen_retained_cargo_binary_plan(
    content: bytes,
    binding: RetainedCargoBinaryBinding,
    *,
    max_bytes: int = 16 * 1024 * 1024,
) -> RetainedCargoBinaryWorkspacePlan:
    """Reopen pinned binary workspace plan bytes and cross-check against binding."""
    if (
        type(max_bytes) is not int
        or max_bytes < 1
        or not isinstance(content, bytes)
        or type(binding) is not RetainedCargoBinaryBinding
        or len(content) > max_bytes
        or not _blob_matches(content, binding.workspace_plan)
    ):
        raise ValueError("retained.cargo.binary.plan-bytes-refused")
    try:
        data = json.loads(content, object_pairs_hook=_unique_object)
        if canonical_json_bytes(data) != content:
            raise ValueError("noncanonical")
        plan = RetainedCargoBinaryWorkspacePlan.from_dict(data)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ValueError("retained.cargo.binary.plan-invalid") from None

    if plan.importer_project_id != binding.importer_project_id:
        raise ValueError("retained.cargo.binary.importer-mismatch")

    disp = PurePosixPath(plan.disposable_root)
    for _, dest in binding.destinations:
        dest_path = PurePosixPath(dest)
        if not dest_path.is_relative_to(disp) or dest_path == disp:
            raise ValueError(
                "retained.cargo.binary.destination-outside-disposable-root"
            )

    binary_by_id = {
        product.artifact_export.identity: product
        for product in binding.exports.binaries
    }
    mapping_ids = {m.binary_export_identity for m in plan.invocation_mappings}
    if mapping_ids != set(binary_by_id):
        raise ValueError("retained.cargo.binary.invocation-mapping-coverage-mismatch")

    for product in binding.exports.binaries:
        if product.target_triple != plan.target_triple:
            raise ValueError("retained.cargo.binary.target-triple-mismatch")
        if (
            product.artifact_export.component_revision
            != binding.provider_component_revision
        ):
            raise ValueError("retained.cargo.binary.provider-revision-mismatch")

    affected_pairs = {
        (transfer.package_name, target)
        for transfer in plan.transfers
        for target in transfer.affected_binary_targets
    }
    product_pairs = {
        (product.package_name, product.binary_target_name)
        for product in binding.exports.binaries
    }
    if affected_pairs != product_pairs:
        raise ValueError("retained.cargo.binary.transfer-product-mismatch")

    for mapping in plan.invocation_mappings:
        if mapping.mode == "private-search-dir":
            assert mapping.private_dir_subpath is not None
            private_dir = disp / mapping.private_dir_subpath
            for _, dest in binding.destinations:
                dest_path = PurePosixPath(dest)
                if dest_path.is_relative_to(private_dir) or private_dir.is_relative_to(
                    dest_path
                ):
                    raise ValueError(
                        "retained.cargo.binary.private-dir-destination-overlap"
                    )

    return plan


def _run_cargo_metadata(
    workspace_dir: Path,
    *,
    cargo_executable: Path,
    environment: Mapping[str, str],
    timeout_seconds: float,
) -> tuple[dict[str, Any], bytes]:
    env = dict(environment)
    env["CARGO_NET_OFFLINE"] = "true"
    proc = run_with_tree_kill(
        [
            str(cargo_executable),
            "metadata",
            "--locked",
            "--offline",
            "--format-version=1",
        ],
        cwd=workspace_dir,
        env=env,
        timeout=timeout_seconds,
        text=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            f"retained.cargo.binary.cargo-metadata-failed:rc={proc.returncode}"
        )
    raw = proc.stdout or b""
    if len(raw) > _MAX_METADATA_BYTES:
        raise ValueError("retained.cargo.binary.cargo-metadata-too-large")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("retained.cargo.binary.cargo-metadata-malformed") from exc
    if not isinstance(parsed, dict):
        raise ValueError("retained.cargo.binary.cargo-metadata-malformed")
    return parsed, raw


def _verify_transfer_invariants(
    metadata: dict[str, Any],
    plan: RetainedCargoBinaryWorkspacePlan,
) -> None:
    packages = metadata.get("packages")
    if not isinstance(packages, list):
        raise ValueError("retained.cargo.binary.metadata-missing-packages")
    by_name: dict[str, dict[str, Any]] = {}
    for pkg in packages:
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            by_name[pkg["name"]] = pkg

    retired_whole = {t.package_name for t in plan.transfers if t.retire_whole_package}
    for pkg_name in retired_whole:
        if pkg_name in by_name:
            raise ValueError(
                f"retained.cargo.binary.retired-package-still-present:{pkg_name}"
            )
    # No remaining workspace package may still depend on a whole-retired package
    for pkg in by_name.values():
        deps = pkg.get("dependencies", [])
        if isinstance(deps, list):
            for dep in deps:
                if isinstance(dep, dict) and dep.get("name") in retired_whole:
                    raise ValueError(
                        "retained.cargo.binary.remaining-dependency-on-retired:"
                        f"{pkg.get('name')}->{dep.get('name')}"
                    )

    for transfer in plan.transfers:
        if transfer.retire_whole_package:
            continue
        pkg = by_name.get(transfer.package_name)
        if pkg is None:
            raise ValueError(
                "retained.cargo.binary.partial-transfer-package-missing:"
                f"{transfer.package_name}"
            )
        targets = pkg.get("targets", [])
        if not isinstance(targets, list):
            raise ValueError("retained.cargo.binary.metadata-targets-invalid")
        observed_bins: set[str] = set()
        has_lib = False
        observed_other: set[str] = set()
        for tgt in targets:
            if not isinstance(tgt, dict):
                continue
            kinds = set(tgt.get("kind", ()))
            tname = tgt.get("name", "")
            if "bin" in kinds:
                observed_bins.add(tname)
            elif (
                "lib" in kinds
                or "rlib" in kinds
                or "cdylib" in kinds
                or "staticlib" in kinds
                or "proc-macro" in kinds
            ):
                has_lib = True
            else:
                observed_other.add(tname)
        for affected in transfer.affected_binary_targets:
            if affected in observed_bins:
                raise ValueError(
                    "retained.cargo.binary.affected-target-still-present:"
                    f"{transfer.package_name}:{affected}"
                )
        if observed_bins != set(transfer.remaining_binary_targets):
            raise ValueError(
                "retained.cargo.binary.remaining-binary-targets-mismatch:"
                f"{transfer.package_name}"
            )
        if has_lib != transfer.remaining_library_target:
            raise ValueError(
                "retained.cargo.binary.remaining-library-target-mismatch:"
                f"{transfer.package_name}"
            )
        missing_other = set(transfer.remaining_other_targets) - observed_other
        if missing_other:
            raise ValueError(
                "retained.cargo.binary.remaining-other-targets-missing:"
                f"{transfer.package_name}:{sorted(missing_other)}"
            )


def _verify_workspace_membership_changes(
    before_workspace_toml: bytes,
    after_workspace_toml: bytes,
    plan: RetainedCargoBinaryWorkspacePlan,
) -> None:
    try:
        before_doc = tomllib.loads(before_workspace_toml.decode("utf-8"))
        after_doc = tomllib.loads(after_workspace_toml.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError("retained.cargo.binary.workspace-toml-invalid") from exc
    before_ws = before_doc.get("workspace", {})
    after_ws = after_doc.get("workspace", {})
    before_members = (
        set(before_ws.get("members", [])) if isinstance(before_ws, dict) else set()
    )
    after_members = (
        set(after_ws.get("members", [])) if isinstance(after_ws, dict) else set()
    )
    for removed in plan.removed_workspace_members:
        if removed in after_members:
            raise ValueError(
                f"retained.cargo.binary.workspace-member-not-removed:{removed}"
            )
        if before_members and removed not in before_members:
            # Allow glob-matched members in before_members; only refuse if
            # neither exact nor glob pattern existed.
            if not any("*" in pattern or "?" in pattern for pattern in before_members):
                raise ValueError(
                    f"retained.cargo.binary.workspace-member-not-in-before:{removed}"
                )
    after_defaults = (
        set(after_ws.get("default-members", []))
        if isinstance(after_ws, dict)
        else set()
    )
    for removed in plan.removed_default_members:
        if removed in after_defaults:
            raise ValueError(
                f"retained.cargo.binary.default-member-not-removed:{removed}"
            )


@dataclass(frozen=True, slots=True)
class ProspectiveCargoBinaryWorkspaceVerification:
    after_metadata_identity: ContentIdentity
    verified_packages: tuple[str, ...]
    remaining_targets_verified: bool = True


def verify_prospective_cargo_binary_workspace(
    root: Path,
    plan: RetainedCargoBinaryWorkspacePlan,
    *,
    after_manifest_bytes: Mapping[str, bytes],
    retired_roots: tuple[str, ...],
    cargo_executable: Path,
    environment: Mapping[str, str],
    timeout_seconds: float = 120.0,
) -> ProspectiveCargoBinaryWorkspaceVerification:
    """Verify prospective Cargo workspace graph in an isolated disposable view.

    Never mutates live source under ``root``. Checks exact manifest before-states,
    applies exact manifest after-states and retired-root removals in the disposable
    view, runs native ``cargo metadata --locked --offline --format-version=1``,
    and validates the observed graph and target transfer invariants.
    """
    require_safe_directory(root)
    ws_live = _workspace_dir(root, plan.workspace_root)
    require_safe_directory(ws_live)

    # Verify exact before-state of every declared manifest in live workspace
    before_ws_toml: bytes | None = None
    after_ws_toml: bytes | None = None
    for change in plan.manifests:
        live_file = _resolve_contained(ws_live, change.path, label=change.path)
        if change.before is None:
            if live_file.exists():
                raise ValueError(
                    f"retained.cargo.binary.manifest-before-collision:{change.path}"
                )
        else:
            if not live_file.is_file():
                raise ValueError(
                    f"retained.cargo.binary.manifest-before-missing:{change.path}"
                )
            live_bytes = live_file.read_bytes()
            if not _blob_matches(live_bytes, change.before):
                raise ValueError(
                    f"retained.cargo.binary.manifest-before-drift:{change.path}"
                )
            if change.path == "Cargo.toml":
                before_ws_toml = live_bytes
        if change.after is not None:
            if change.path not in after_manifest_bytes:
                raise ValueError(
                    f"retained.cargo.binary.manifest-after-missing:{change.path}"
                )
            if not _blob_matches(after_manifest_bytes[change.path], change.after):
                raise ValueError(
                    f"retained.cargo.binary.manifest-after-digest-mismatch:{change.path}"
                )
            if change.path == "Cargo.toml":
                after_ws_toml = after_manifest_bytes[change.path]

    if before_ws_toml is not None and after_ws_toml is not None:
        _verify_workspace_membership_changes(before_ws_toml, after_ws_toml, plan)

    with tempfile.TemporaryDirectory(prefix="litai-bin-view-") as tmp:
        view_root = Path(tmp).resolve() / "project"
        ignore_names = {"target", ".git", PurePosixPath(plan.disposable_root).parts[0]}

        def _ignore(directory: str, entries: list[str]) -> set[str]:
            rel = Path(directory).relative_to(root)
            if rel == Path("."):
                return {name for name in entries if name in ignore_names}
            return {name for name in entries if name == "target"}

        shutil.copytree(root, view_root, symlinks=False, ignore=_ignore)
        ws_view = _workspace_dir(view_root, plan.workspace_root)

        # Remove retired roots inside disposable view only
        for rel_retired in retired_roots:
            target = _resolve_contained(view_root, rel_retired, label=rel_retired)
            if not target.exists():
                raise ValueError(
                    f"retained.cargo.binary.retired-root-missing:{rel_retired}"
                )
            if target.is_dir():
                shutil.rmtree(target)
            else:
                target.unlink()

        # Apply prospective manifest after-state inside disposable view only
        for change in plan.manifests:
            target = _resolve_contained(ws_view, change.path, label=change.path)
            if change.after is None:
                if target.exists():
                    target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(after_manifest_bytes[change.path])

        metadata, raw_meta = _run_cargo_metadata(
            ws_view,
            cargo_executable=cargo_executable,
            environment=environment,
            timeout_seconds=timeout_seconds,
        )
        verify_cargo_workspace_graph(
            metadata,
            workspace_root=ws_view.resolve(),
            expected=plan.expected_after_graph,
        )
        _verify_transfer_invariants(metadata, plan)
        verified_pkgs = tuple(
            sorted(
                pkg["name"]
                for pkg in metadata.get("packages", [])
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str)
            )
        )
        return ProspectiveCargoBinaryWorkspaceVerification(
            after_metadata_identity=ContentIdentity.parse_uri(
                f"sha256:{_sha256_bytes(raw_meta)}"
            ),
            verified_packages=verified_pkgs,
            remaining_targets_verified=True,
        )


@dataclass(frozen=True, slots=True)
class RealizedBinaryInvocation:
    """Verified materialized executable + invocation environment binding."""

    binary_export_identity: ContentIdentity
    mode: str
    declared_basename: str
    materialized_executable: Path
    executable_sha256: str
    executable_mode: int
    environment_variable: str
    environment_value: str
    private_entry_path: Path | None = None
    private_entry_sha256: str | None = None

    def to_evidence_dict(self, *, root: Path) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "binary_export_identity": self.binary_export_identity.to_dict(),
            "mode": self.mode,
            "declared_basename": self.declared_basename,
            "materialized_relative_path": (
                self.materialized_executable.relative_to(root).as_posix()
            ),
            "executable_sha256": self.executable_sha256,
            "executable_mode_octal": oct(self.executable_mode),
            "environment_variable": self.environment_variable,
        }
        if (
            self.private_entry_path is not None
            and self.private_entry_sha256 is not None
        ):
            doc["private_entry_relative_path"] = self.private_entry_path.relative_to(
                root
            ).as_posix()
            doc["private_entry_sha256"] = self.private_entry_sha256
        return doc


@dataclass(init=False, frozen=True, eq=False)
class RetainedCargoBinaryMaterialization:
    """Live custody handle over materialized native binary exports and private dirs."""

    root: Path
    binding: RetainedCargoBinaryBinding
    plan: RetainedCargoBinaryWorkspacePlan
    invocations: tuple[RealizedBinaryInvocation, ...]
    materialization_identity: ContentIdentity
    _snapshots: tuple[tuple[Path, tuple[str, int, int]], ...] = field(repr=False)

    def __init__(
        self,
        *,
        key: object,
        root: Path,
        binding: RetainedCargoBinaryBinding,
        plan: RetainedCargoBinaryWorkspacePlan,
        invocations: tuple[RealizedBinaryInvocation, ...],
        materialization_identity: ContentIdentity,
        snapshots: tuple[tuple[Path, tuple[str, int, int]], ...],
    ) -> None:
        if key is not _BINARY_CREATION_KEY:
            raise TypeError("retained.cargo.binary.live-materialization-required")
        for attr, val in (
            ("root", root),
            ("binding", binding),
            ("plan", plan),
            ("invocations", invocations),
            ("materialization_identity", materialization_identity),
            ("_snapshots", snapshots),
        ):
            object.__setattr__(self, attr, val)

    def __copy__(self) -> Any:
        raise TypeError("retained.cargo.binary.not-copyable")

    def __deepcopy__(self, memo: Any) -> Any:
        raise TypeError("retained.cargo.binary.not-copyable")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("retained.cargo.binary.not-serializable")

    def require_unchanged(self) -> None:
        for path, expected in self._snapshots:
            actual = _file_snapshot(path)
            if actual != expected:
                raise ValueError(
                    f"retained.cargo.binary.materialized-file-mutated:{path.name}"
                )

    def apply_environment(
        self,
        base_env: Mapping[str, str],
        *,
        measured_tool_dirs: tuple[Path, ...] = (),
    ) -> dict[str, str]:
        """Derive consumer environment strictly from materialized invocations."""
        env = dict(base_env)
        path_prefixes: list[str] = []
        for inv in self.invocations:
            if inv.mode == "named-env-var":
                env[inv.environment_variable] = inv.environment_value
            elif inv.environment_variable == "PATH":
                if inv.environment_value not in path_prefixes:
                    path_prefixes.append(inv.environment_value)
            else:
                env[inv.environment_variable] = inv.environment_value
        if path_prefixes:
            tool_dirs = [str(d) for d in measured_tool_dirs if str(d)]
            env["PATH"] = os.pathsep.join([*path_prefixes, *tool_dirs])
        return env


def materialize_retained_cargo_binary(
    root: Path,
    *,
    binding: RetainedCargoBinaryBinding,
    plan: RetainedCargoBinaryWorkspacePlan,
    archive_blobs: Mapping[BlobRef, bytes],
    expected_target_triple: str,
    max_archive_bytes: int = 64 * 1024 * 1024,
    max_entries: int = 10_000,
) -> RetainedCargoBinaryMaterialization:
    """Materialize qualified executable exports exclusively under plan.disposable_root.

    Verifies target compatibility, exact archive directory-export hashes,
    executable mode / Windows naming, runtime companions, and non-ambient
    invocation bindings without touching authored source or overwriting foreign files.
    """
    require_safe_directory(root)
    if expected_target_triple != plan.target_triple:
        raise ValueError(
            "retained.cargo.binary.target-incompatible:"
            f"expected={expected_target_triple} plan={plan.target_triple}"
        )
    disp_root = _resolve_contained(root, plan.disposable_root, label="disposable_root")
    if disp_root.exists() and not disp_root.is_dir():
        raise ValueError("retained.cargo.binary.disposable-root-not-directory")
    disp_root.mkdir(parents=True, exist_ok=True)

    destinations = dict(binding.destinations)
    product_by_id = {
        product.artifact_export.identity: product
        for product in binding.exports.binaries
    }
    mapping_by_id = {
        mapping.binary_export_identity: mapping for mapping in plan.invocation_mappings
    }

    snapshots: list[tuple[Path, tuple[str, int, int]]] = []
    realized_executables: dict[ContentIdentity, Path] = {}
    remaining_bytes = max_archive_bytes
    remaining_entries = max_entries

    for manifest in binding.exports.graph.manifests:
        for export in manifest.exports:
            if export.blob not in archive_blobs:
                raise ValueError(
                    f"retained.cargo.binary.archive-blob-missing:{export.identity.uri}"
                )
            blob_bytes = archive_blobs[export.blob]
            entries = read_directory_export(
                blob_bytes,
                export.blob,
                max_bytes=remaining_bytes,
                max_entries=remaining_entries,
            )
            remaining_bytes -= export.blob.size
            remaining_entries -= len(entries)

            dest_rel = destinations[export.identity]
            dest_dir = _resolve_contained(root, dest_rel, label=dest_rel)
            if dest_dir.exists():
                raise ValueError(
                    f"retained.cargo.binary.destination-collision:{dest_rel}"
                )
            dest_dir.mkdir(parents=True, exist_ok=False)

            written_paths: set[str] = set()
            for entry in entries:
                target_file = _resolve_contained(dest_dir, entry.path, label=entry.path)
                target_file.parent.mkdir(parents=True, exist_ok=True)
                target_file.write_bytes(entry.content)
                if os.name == "posix":
                    os.chmod(target_file, entry.mode)
                written_paths.add(entry.path)

            product = product_by_id.get(export.identity)
            if product is not None:
                if product.target_triple != expected_target_triple:
                    raise ValueError("retained.cargo.binary.product-target-mismatch")
                if product.executable_relative_path not in written_paths:
                    raise ValueError(
                        "retained.cargo.binary.executable-missing-from-package:"
                        f"{product.executable_relative_path}"
                    )
                exe_path = _resolve_contained(
                    dest_dir,
                    product.executable_relative_path,
                    label=product.executable_relative_path,
                )
                if os.name == "posix" and not is_windows_target_triple(
                    product.target_triple
                ):
                    st_mode = stat.S_IMODE(exe_path.lstat().st_mode)
                    if (st_mode & 0o111) == 0:
                        raise ValueError(
                            "retained.cargo.binary.executable-mode-missing:"
                            f"{product.executable_relative_path}"
                        )
                snapshots.append((exe_path, _file_snapshot(exe_path)))
                for companion in product.runtime_companion_paths:
                    if companion not in written_paths:
                        raise ValueError(
                            "retained.cargo.binary.runtime-companion-missing:"
                            f"{companion}"
                        )
                    comp_path = _resolve_contained(dest_dir, companion, label=companion)
                    snapshots.append((comp_path, _file_snapshot(comp_path)))
                realized_executables[export.identity] = exe_path

    invocations: list[RealizedBinaryInvocation] = []
    for export_id, _product in sorted(
        product_by_id.items(), key=lambda pair: pair[0].uri
    ):
        mapping = mapping_by_id[export_id]
        exe_path = realized_executables[export_id]
        exe_sha, _, exe_mode = _file_snapshot(exe_path)
        if mapping.mode == "named-env-var":
            assert mapping.variable_name is not None
            invocations.append(
                RealizedBinaryInvocation(
                    binary_export_identity=export_id,
                    mode="named-env-var",
                    declared_basename=mapping.declared_basename,
                    materialized_executable=exe_path,
                    executable_sha256=exe_sha,
                    executable_mode=exe_mode,
                    environment_variable=mapping.variable_name,
                    environment_value=str(exe_path),
                )
            )
        else:
            assert mapping.directory_variable is not None
            assert mapping.private_dir_subpath is not None
            private_dir = _resolve_contained(
                disp_root,
                mapping.private_dir_subpath,
                label=mapping.private_dir_subpath,
            )
            private_dir.mkdir(parents=True, exist_ok=True)
            private_entry = private_dir / mapping.declared_basename
            if private_entry.exists() or private_entry.is_symlink():
                raise ValueError(
                    "retained.cargo.binary.private-basename-collision:"
                    f"{mapping.declared_basename}"
                )
            # Copy exact verified bytes (portable across POSIX and Windows without
            # relying on symlink privileges) and enforce executable mode.
            private_entry.write_bytes(exe_path.read_bytes())
            if os.name == "posix" and not is_windows_target_triple(plan.target_triple):
                os.chmod(private_entry, exe_mode | 0o111)
            entry_snap = _file_snapshot(private_entry)
            snapshots.append((private_entry, entry_snap))
            invocations.append(
                RealizedBinaryInvocation(
                    binary_export_identity=export_id,
                    mode="private-search-dir",
                    declared_basename=mapping.declared_basename,
                    materialized_executable=exe_path,
                    executable_sha256=exe_sha,
                    executable_mode=exe_mode,
                    environment_variable=mapping.directory_variable,
                    environment_value=str(private_dir),
                    private_entry_path=private_entry,
                    private_entry_sha256=entry_snap[0],
                )
            )

    mat_identity = canonical_identity(
        {
            "schema": "literate-ai/retained-cargo-binary-materialization@1",
            "binding_identity": binding.identity.uri,
            "plan_identity": plan.identity.uri,
            "target_triple": plan.target_triple,
            "invocations": [inv.to_evidence_dict(root=root) for inv in invocations],
        }
    )
    materialization = RetainedCargoBinaryMaterialization(
        key=_BINARY_CREATION_KEY,
        root=root,
        binding=binding,
        plan=plan,
        invocations=tuple(invocations),
        materialization_identity=mat_identity,
        snapshots=tuple(snapshots),
    )
    materialization.require_unchanged()
    return materialization


def _default_write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _default_remove_path(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink()


@dataclass(frozen=True, slots=True)
class BinaryRetirementJournal:
    """Recoverable backup journal written before any live workspace edit."""

    journal_dir: Path
    journal_identity: ContentIdentity
    retired_roots: tuple[str, ...]
    manifest_paths: tuple[str, ...]


def apply_retained_cargo_binary_retirement(
    root: Path,
    *,
    plan: RetainedCargoBinaryWorkspacePlan,
    retirement: RetainedCargoBinarySourceRetirement,
    after_manifest_bytes: Mapping[str, bytes],
    acknowledge_source_retirement: bool,
    _write_hook: Callable[[Path, bytes], None] | None = None,
    _remove_hook: Callable[[Path], None] | None = None,
) -> BinaryRetirementJournal:
    """Transactionally publish reviewed manifests and retire exact binary source.

    Writes recoverable before-state journal first, verifies exact before-states
    against concurrent foreign changes, and rolls back ONLY exact owned edits on
    any mid-apply failure without disturbing foreign or unrelated files.
    """
    if acknowledge_source_retirement is not True:
        raise ValueError("retained.cargo.binary.retirement-acknowledgement-required")
    if (
        retirement.importer_project_id != plan.importer_project_id
        or retirement.plan_identity != plan.identity
    ):
        raise ValueError("retained.cargo.binary.retirement-plan-mismatch")

    require_safe_directory(root)
    ws_dir = _workspace_dir(root, plan.workspace_root)
    journal_dir = _resolve_contained(
        root, retirement.journal_root, label="journal_root"
    )
    if journal_dir.exists():
        raise ValueError("retained.cargo.binary.journal-collision")

    # Protect disposable root and remaining manifests from retirement overlap
    disp = PurePosixPath(plan.disposable_root)
    for rel_retired in retirement.retired_roots:
        rpath = PurePosixPath(rel_retired)
        if rpath.is_relative_to(disp) or disp.is_relative_to(rpath):
            raise ValueError("retained.cargo.binary.retirement-overlaps-disposable")

    # Verify exact before-states BEFORE touching anything
    before_manifests: dict[str, bytes | None] = {}
    for change in plan.manifests:
        mpath = _resolve_contained(ws_dir, change.path, label=change.path)
        if change.before is None:
            if mpath.exists():
                raise ValueError(
                    f"retained.cargo.binary.manifest-before-collision:{change.path}"
                )
            before_manifests[change.path] = None
        else:
            if not mpath.is_file():
                raise ValueError(
                    f"retained.cargo.binary.manifest-before-missing:{change.path}"
                )
            live_bytes = mpath.read_bytes()
            if not _blob_matches(live_bytes, change.before):
                raise ValueError(
                    f"retained.cargo.binary.manifest-before-drift:{change.path}"
                )
            before_manifests[change.path] = live_bytes
        if change.after is not None:
            if change.path not in after_manifest_bytes or not _blob_matches(
                after_manifest_bytes[change.path], change.after
            ):
                raise ValueError(
                    f"retained.cargo.binary.manifest-after-invalid:{change.path}"
                )

    retired_targets: list[tuple[str, Path, bool]] = []
    for rel_retired in retirement.retired_roots:
        target = _resolve_contained(root, rel_retired, label=rel_retired)
        if not target.exists():
            raise ValueError(
                f"retained.cargo.binary.retired-root-missing:{rel_retired}"
            )
        retired_targets.append((rel_retired, target, target.is_dir()))

    # 1. Write recoverable journal before mutating live files
    journal_dir.mkdir(parents=True, exist_ok=False)
    manifest_backup_root = journal_dir / "manifests"
    retired_backup_root = journal_dir / "retired"
    manifest_backup_root.mkdir(parents=True, exist_ok=False)
    retired_backup_root.mkdir(parents=True, exist_ok=False)

    journal_records: dict[str, Any] = {
        "schema": "literate-ai/retained-cargo-binary-retirement-journal@1",
        "plan_identity": plan.identity.uri,
        "retirement_identity": retirement.identity.uri,
        "manifests": [],
        "retired_roots": list(retirement.retired_roots),
    }
    for change in plan.manifests:
        bdata = before_manifests[change.path]
        if bdata is not None:
            backup = manifest_backup_root / change.path
            backup.parent.mkdir(parents=True, exist_ok=True)
            backup.write_bytes(bdata)
        journal_records["manifests"].append(
            {
                "path": change.path,
                "had_before": bdata is not None,
                "before_sha256": _sha256_bytes(bdata) if bdata is not None else None,
            }
        )
    for rel_retired, target, is_dir in retired_targets:
        backup = retired_backup_root / rel_retired
        backup.parent.mkdir(parents=True, exist_ok=True)
        if is_dir:
            shutil.copytree(target, backup, symlinks=False)
        else:
            backup.write_bytes(target.read_bytes())

    journal_bytes = canonical_json_bytes(journal_records)
    (journal_dir / "journal.json").write_bytes(journal_bytes)

    # 2. Apply owned edits with exact rollback on failure
    writer = _write_hook or _default_write_file
    remover = _remove_hook or _default_remove_path
    applied_manifests: list[CargoManifestChange] = []
    removed_retired: list[tuple[str, Path, bool]] = []

    try:
        for change in plan.manifests:
            mpath = _resolve_contained(ws_dir, change.path, label=change.path)
            if change.after is None:
                if mpath.exists():
                    remover(mpath)
            else:
                writer(mpath, after_manifest_bytes[change.path])
            applied_manifests.append(change)

        for rel_retired, target, is_dir in retired_targets:
            if target.exists():
                remover(target)
            removed_retired.append((rel_retired, target, is_dir))
    except BaseException:
        # Roll back ONLY exact owned changes from our journal, in reverse order
        for rel_retired, target, is_dir in reversed(removed_retired):
            backup = retired_backup_root / rel_retired
            if is_dir:
                if target.exists():
                    shutil.rmtree(target)
                shutil.copytree(backup, target, symlinks=False)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(backup.read_bytes())
        for change in reversed(applied_manifests):
            mpath = _resolve_contained(ws_dir, change.path, label=change.path)
            bdata = before_manifests[change.path]
            if bdata is None:
                if mpath.exists():
                    mpath.unlink()
            else:
                mpath.parent.mkdir(parents=True, exist_ok=True)
                mpath.write_bytes(bdata)
        raise

    return BinaryRetirementJournal(
        journal_dir=journal_dir,
        journal_identity=ContentIdentity.parse_uri(
            f"sha256:{_sha256_bytes(journal_bytes)}"
        ),
        retired_roots=retirement.retired_roots,
        manifest_paths=tuple(c.path for c in plan.manifests),
    )


def execute_and_admit_retained_cargo_binary(
    root: Path,
    *,
    binding: RetainedCargoBinaryBinding,
    plan: RetainedCargoBinaryWorkspacePlan,
    materialization: RetainedCargoBinaryMaterialization,
    retirement: RetainedCargoBinarySourceRetirement,
    acknowledge_source_retirement: bool,
    allow_host_execution: bool,
    cargo: LocalComponentToolBinding,
    rustc: LocalComponentToolBinding,
    gate_tools: Mapping[str, LocalComponentToolBinding],
    environment: Mapping[str, str],
    offline: bool = True,
    timeout_seconds: float = 300.0,
) -> RetainedCargoBinaryAdmissionReceipt:
    """Verify post-retirement Cargo metadata, run consumer gates with bound binary,
    and issue an auditable admission receipt.
    """
    if allow_host_execution is not True:
        raise ValueError("retained.cargo.binary.host-execution-not-authorized")
    if acknowledge_source_retirement is not True:
        raise ValueError("retained.cargo.binary.retirement-acknowledgement-required")
    if (
        type(materialization) is not RetainedCargoBinaryMaterialization
        or materialization.binding != binding
        or materialization.plan != plan
        or materialization.root != root
    ):
        raise TypeError("retained.cargo.binary.live-materialization-required")
    if (
        retirement.importer_project_id != binding.importer_project_id
        or retirement.binding_identity != binding.identity
        or retirement.plan_identity != plan.identity
    ):
        raise ValueError("retained.cargo.binary.retirement-authority-mismatch")
    if (
        cargo.authority_identity != plan.cargo_identity
        or rustc.authority_identity != plan.rustc_identity
    ):
        raise ValueError("retained.cargo.binary.toolchain-authority-mismatch")

    materialization.require_unchanged()

    ws_dir = _workspace_dir(root, plan.workspace_root)
    # Verify all retired roots are genuinely absent
    for rel_retired in retirement.retired_roots:
        target = _resolve_contained(root, rel_retired, label=rel_retired)
        if target.exists() or target.is_symlink():
            raise ValueError(
                f"retained.cargo.binary.retired-root-still-exists:{rel_retired}"
            )

    # Snapshot post-retirement manifest bytes before running consumer gates
    manifest_snapshots: list[tuple[Path, str]] = []
    for change in plan.manifests:
        mpath = _resolve_contained(ws_dir, change.path, label=change.path)
        if change.after is None:
            if mpath.exists():
                raise ValueError(
                    f"retained.cargo.binary.manifest-after-should-be-absent:{change.path}"
                )
        else:
            if not mpath.is_file():
                raise ValueError(
                    f"retained.cargo.binary.manifest-after-missing:{change.path}"
                )
            data = mpath.read_bytes()
            if not _blob_matches(data, change.after):
                raise ValueError(
                    f"retained.cargo.binary.manifest-after-drift:{change.path}"
                )
            manifest_snapshots.append((mpath, _sha256_bytes(data)))

    # Verify live post-retirement Cargo metadata matches expected_after_graph
    metadata, raw_meta = _run_cargo_metadata(
        ws_dir,
        cargo_executable=Path(cargo.executable),
        environment=environment,
        timeout_seconds=min(timeout_seconds, 120.0),
    )
    verify_cargo_workspace_graph(
        metadata,
        workspace_root=ws_dir.resolve(),
        expected=plan.expected_after_graph,
    )
    _verify_transfer_invariants(metadata, plan)
    after_meta_identity = ContentIdentity.parse_uri(f"sha256:{_sha256_bytes(raw_meta)}")

    # Build strictly bounded tool-dir + invocation environment for consumer gates
    measured_dirs: list[Path] = []
    for tool in (cargo, rustc, *gate_tools.values()):
        parent = Path(tool.executable).parent
        if parent not in measured_dirs:
            measured_dirs.append(parent)
    base_gate_env = dict(environment)
    base_gate_env["CARGO"] = str(cargo.executable)
    base_gate_env["RUSTC"] = str(rustc.executable)
    if offline:
        base_gate_env["CARGO_NET_OFFLINE"] = "true"
    gate_env = materialization.apply_environment(
        base_gate_env, measured_tool_dirs=tuple(measured_dirs)
    )

    deadline = time.monotonic() + timeout_seconds
    gate_observations: list[dict[str, Any]] = []
    for command in plan.gate_policy.commands:
        tool_name = command.argv[0]
        if tool_name not in gate_tools:
            raise ValueError(f"retained.cargo.binary.gate-tool-unmeasured:{tool_name}")
        tool = gate_tools[tool_name]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("retained.cargo.binary.consumer-gate-timeout")
        cmd_cwd = (
            root
            if command.working_directory == "."
            else _resolve_contained(
                root, command.working_directory, label=command.working_directory
            )
        )
        resolved_argv = [str(tool.executable), *command.argv[1:]]
        try:
            proc = run_with_tree_kill(
                resolved_argv,
                cwd=cmd_cwd,
                env=gate_env,
                timeout=remaining,
                text=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(
                f"retained.cargo.binary.consumer-gate-timeout:{command.step_id}"
            ) from exc
        stdout = proc.stdout or b""
        stderr = proc.stderr or b""
        if len(stdout) > _MAX_GATE_OUTPUT_BYTES or len(stderr) > _MAX_GATE_OUTPUT_BYTES:
            raise ValueError(
                f"retained.cargo.binary.consumer-gate-output-exceeded:{command.step_id}"
            )
        if proc.returncode != 0:
            raise ValueError(
                f"retained.cargo.binary.consumer-gate-failed:{command.step_id}:"
                f"rc={proc.returncode}"
            )
        # Re-check custody after EVERY command to detect in-command mutation!
        materialization.require_unchanged()
        for mpath, expected_sha in manifest_snapshots:
            if not mpath.is_file() or _sha256_bytes(mpath.read_bytes()) != expected_sha:
                raise ValueError(
                    "retained.cargo.binary.manifest-mutated-during-gate:"
                    f"{command.step_id}"
                )
        gate_observations.append(
            {
                "step_id": command.step_id,
                "tool_identity": (
                    tool.authority_identity.uri
                    if tool.authority_identity is not None
                    else ""
                ),
                "exit_code": proc.returncode,
                "stdout_sha256": _sha256_bytes(stdout),
                "stderr_sha256": _sha256_bytes(stderr),
            }
        )

    return RetainedCargoBinaryAdmissionReceipt(
        importer_project_id=binding.importer_project_id,
        binding_identity=binding.identity,
        plan_identity=plan.identity,
        qualification_identity=binding.qualification_identity,
        run_identity=binding.run_identity,
        verifier_identity=binding.verifier_identity,
        policy_identity=binding.policy_identity,
        cargo_identity=plan.cargo_identity,
        rustc_identity=plan.rustc_identity,
        target_triple=plan.target_triple,
        after_metadata_identity=after_meta_identity,
        disposable_materialization_identity=materialization.materialization_identity,
        invocation_evidence=tuple(
            inv.to_evidence_dict(root=root) for inv in materialization.invocations
        ),
        consumer_gate_observations=tuple(gate_observations),
        test_accounting=plan.test_accounting,
        retirement_identity=retirement.identity,
        retired_roots=retirement.retired_roots,
        outcome="admitted",
    )


def reopen_retained_cargo_binary_receipt(
    receipt_bytes: bytes,
    *,
    binding: RetainedCargoBinaryBinding,
    plan: RetainedCargoBinaryWorkspacePlan,
    retirement: RetainedCargoBinarySourceRetirement,
    max_bytes: int = 16 * 1024 * 1024,
) -> RetainedCargoBinaryAdmissionReceipt:
    """Offline reopening of an archived binary admission receipt.

    Proves only that the canonical receipt matches the reviewed binding, plan,
    and retirement records; grants no live authority and executes no processes.
    """
    if (
        type(max_bytes) is not int
        or max_bytes < 1
        or not isinstance(receipt_bytes, bytes)
        or len(receipt_bytes) > max_bytes
    ):
        raise ValueError("retained.cargo.binary.receipt-bytes-refused")
    try:
        data = json.loads(receipt_bytes, object_pairs_hook=_unique_object)
        if canonical_json_bytes(data) != receipt_bytes:
            raise ValueError("noncanonical")
        receipt = RetainedCargoBinaryAdmissionReceipt.from_dict(data)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise ValueError("retained.cargo.binary.receipt-invalid") from None

    if (
        receipt.importer_project_id != binding.importer_project_id
        or receipt.binding_identity != binding.identity
        or receipt.plan_identity != plan.identity
        or receipt.qualification_identity != binding.qualification_identity
        or receipt.run_identity != binding.run_identity
        or receipt.verifier_identity != binding.verifier_identity
        or receipt.policy_identity != binding.policy_identity
        or receipt.cargo_identity != plan.cargo_identity
        or receipt.rustc_identity != plan.rustc_identity
        or receipt.target_triple != plan.target_triple
        or receipt.test_accounting != plan.test_accounting
        or receipt.retirement_identity != retirement.identity
        or receipt.retired_roots != retirement.retired_roots
    ):
        raise ValueError("retained.cargo.binary.receipt-authority-mismatch")

    expected_steps = [cmd.step_id for cmd in plan.gate_policy.commands]
    observed_steps = [obs.get("step_id") for obs in receipt.consumer_gate_observations]
    if observed_steps != expected_steps or any(
        obs.get("exit_code") != 0 for obs in receipt.consumer_gate_observations
    ):
        raise ValueError("retained.cargo.binary.receipt-gate-coverage-mismatch")

    expected_exports = sorted(
        p.artifact_export.identity.uri for p in binding.exports.binaries
    )
    observed_exports = sorted(
        ContentIdentity.from_dict(ev["binary_export_identity"]).uri
        for ev in receipt.invocation_evidence
        if isinstance(ev.get("binary_export_identity"), dict)
    )
    if observed_exports != expected_exports:
        raise ValueError("retained.cargo.binary.receipt-invocation-mismatch")

    return receipt


__all__ = [
    "BinaryRetirementJournal",
    "ProspectiveCargoBinaryWorkspaceVerification",
    "RealizedBinaryInvocation",
    "RetainedCargoBinaryMaterialization",
    "apply_retained_cargo_binary_retirement",
    "execute_and_admit_retained_cargo_binary",
    "materialize_retained_cargo_binary",
    "reopen_retained_cargo_binary_plan",
    "reopen_retained_cargo_binary_receipt",
    "verify_prospective_cargo_binary_workspace",
]

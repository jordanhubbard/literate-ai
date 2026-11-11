"""Inert native Cargo graph replay against independently supplied current intent."""

from __future__ import annotations

import hashlib
from pathlib import PurePosixPath, PureWindowsPath

from literate_ai.adapters.directory_artifacts import read_directory_export
from literate_ai.adapters.lifecycle.native_cargo_inputs import (
    bind_native_cargo_inputs,
    validate_native_cargo_provider_locks,
)
from literate_ai.adapters.lifecycle.native_cargo_projection import (
    MAX_PROJECTION_BYTES,
    MAX_PROJECTION_FILES,
    original_native_cargo_manifest,
    project_native_cargo_graph,
    validate_native_cargo_metadata,
)
from literate_ai.adapters.lifecycle.standard_cargo import StandardCargoTarget
from literate_ai.contracts import ComponentLock, DependencyKind, LibraryConsumerBinding
from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes
from literate_ai.contracts.source_index import generated_source_tree_identity


def verify_native_cargo_evidence(
    reader,
    *,
    plan,
    target,
    files,
    exports,
    evidence,
    metadata,
    lock_bytes,
    provider_exports,
    provider_materials,
    current_commands,
    current_lock,
):
    """Decode no capabilities and touch no historical paths or native tools.

    The caller verifies each same-run provider's finalized BUILD and
    supplies the current locked intent independently of the candidate archive.
    Recorded absolute paths serve only as coordinates in observed metadata.
    """
    from literate_ai.adapters.qualification_capture import QualificationCaptureError

    def require(condition):
        if not condition:
            raise QualificationCaptureError(
                "qualification.capture.cargo-native-mismatch"
            )

    def same(actual, expected):
        require(canonical_json_bytes(actual) == canonical_json_bytes(expected))

    def digest(value):
        return ContentIdentity.parse_uri("sha256:" + hashlib.sha256(value).hexdigest())

    require(isinstance(current_lock, ComponentLock) and bool(current_commands))
    require(type(evidence) is dict)
    schemas = {
        "literate-ai/standard-native-cargo-evidence@1": 1,
        "literate-ai/standard-native-cargo-evidence@2": 2,
    }
    require(evidence.get("schema") in schemas)
    version = schemas[evidence["schema"]]
    contracts = {revision.uri: value for revision, value in current_commands.items()}
    require(plan.component_revision.uri in contracts)
    contract = contracts[plan.component_revision.uri]
    require(contract.locked_build_authority_identity == target.identity)
    require(
        plan.component_revision
        in {node.revision.identity for node in current_lock.nodes}
    )
    available = {identity.uri: value for identity, value in provider_exports.items()}
    providers = tuple(
        available[identity.uri] for identity in plan.provider_artifact_identities
    )
    require(
        all(
            row.identity == identity
            for row, identity in zip(
                providers, plan.provider_artifact_identities, strict=True
            )
        )
    )

    def bindings_for(consumer, artifacts):
        bindings = []
        for artifact in artifacts:
            provider_contract = contracts[artifact.component_revision.uri]
            if not provider_contract.is_library:
                continue
            surface = provider_contract.library_import_surface
            edges = tuple(
                edge
                for edge in current_lock.edges
                if (
                    edge.consumer_revision == consumer
                    and edge.provider_revision == artifact.component_revision
                    and edge.kind is DependencyKind.GENERATION
                )
            )
            require(bool(edges) and surface is not None)
            for edge in edges:
                require(
                    surface.capability(edge.capability).interface_identity
                    == edge.public_interface_identity
                )
                bindings.append(
                    LibraryConsumerBinding(
                        consumer_component_revision=consumer,
                        provider_component_revision=artifact.component_revision,
                        capability=edge.capability,
                        interface_identity=edge.public_interface_identity,
                        artifact_identity=artifact.identity,
                        import_surface_identity=surface.identity,
                        target_identity=artifact.target_identity,
                        dependency_artifact_identities=artifact.dependency_artifact_identities,
                    )
                )
        return tuple(sorted(bindings, key=lambda row: row.identity.uri))

    bindings = bindings_for(plan.component_revision, providers)
    selected = {}
    pending = list(providers)
    while pending:
        artifact = pending.pop()
        if artifact.identity in selected:
            continue
        require(len(selected) < MAX_PROJECTION_FILES)
        selected[artifact.identity] = artifact
        pending.extend(
            available[identity.uri]
            for identity in artifact.dependency_artifact_identities
        )
    materials = []
    manifests = {}
    for artifact in sorted(selected.values(), key=lambda value: value.export_id):
        require(available[artifact.identity.uri] == artifact)
        value = {
            "export_id": artifact.export_id,
            "blob": artifact.blob.to_dict(),
            "role": artifact.role,
            "abi_identity": artifact.abi_identity.uri,
            "target_identity": artifact.target_identity.uri,
            "source_tree_identity": artifact.source_tree_identity.uri,
            "toolchain_identity": artifact.toolchain_identity.uri,
        }
        direct_bindings = [
            row.to_dict()
            for row in bindings
            if row.artifact_identity == artifact.identity
        ]
        if direct_bindings:
            value["library_consumer_bindings"] = direct_bindings
        materials.append(value)
        provider_contract = contracts[artifact.component_revision.uri]
        if not provider_contract.is_library:
            continue
        target_id = provider_contract.locked_build_authority_identity
        raw = reader.read_json(target_id)
        provider_target = StandardCargoTarget(
            component_revision=ContentIdentity.parse_uri(raw["component_revision"]),
            build_system_resolver_identity=ContentIdentity.parse_uri(
                raw["build_system_resolver_identity"]
            ),
            build_system_toolchain_identity=ContentIdentity.parse_uri(
                raw["build_system_toolchain_identity"]
            ),
            language_compiler_identity=ContentIdentity.parse_uri(
                raw["language_compiler_identity"]
            ),
            manifest=raw["manifest"],
            binary=raw["binary"],
            rustc_command=tuple(raw["rustc_command"]),
            library=raw.get("library", False),
        )
        same(raw, provider_target.identity_document())
        require(provider_target.identity == target_id and provider_target.library)
        require(provider_target.component_revision == artifact.component_revision)
        require(
            provider_target.build_system_resolver_identity
            == provider_contract.build_system_resolver_identity
        )
        require(
            provider_target.build_system_toolchain_identity
            == provider_contract.build_system_toolchain_identity
        )
        require(
            provider_target.language_compiler_identity
            == provider_contract.language_compiler_identity
        )
        manifests[artifact.component_revision.uri] = provider_target.manifest
        # Transitive library inputs need their own current generation edges too.
        bindings_for(
            artifact.component_revision,
            tuple(
                available[identity.uri]
                for identity in artifact.dependency_artifact_identities
            ),
        )
    same(provider_materials, materials)
    native = bind_native_cargo_inputs(
        consumer_revision=plan.component_revision,
        target_identity=contract.artifact_export.target_identity,
        providers=providers,
        available_exports=available,
        contracts=contracts,
        manifest_paths=manifests,
        current_bindings=bindings,
        read_blob=lambda blob: reader.read_bytes(
            ContentIdentity.parse_uri(blob.identity)
        ),
    )
    require(native is not None)
    graph, sources = native
    original_id = ContentIdentity.parse_uri(evidence["original_manifest_identity"])

    def library_members():
        require(target.library and len(exports) == 1)
        export = exports[0]
        return read_directory_export(
            reader.read_bytes(ContentIdentity.parse_uri(export.blob.identity)),
            export.blob,
            max_bytes=MAX_PROJECTION_BYTES,
            max_entries=MAX_PROJECTION_FILES,
        )

    try:
        original = reader.read_bytes(original_id)
    except QualificationCaptureError as error:
        require(version == 1 and str(error) == "qualification.capture.record-missing")
        original = original_native_cargo_manifest(
            library_members(), target.manifest, plan.component_revision
        )
    try:
        source_index = reader.read_json(plan.request.source_tree_identity)
    except QualificationCaptureError as error:
        # Historical @1 library packages can supply their original source
        # closure without inventing a missing source-index record. Executable
        # packages without that evidence still fail closed.
        require(
            version == 1
            and target.library
            and str(error) == "qualification.capture.record-missing"
        )
        members = library_members()
        require(
            original_native_cargo_manifest(
                members, target.manifest, plan.component_revision
            )
            == original
        )
        source = {
            row.path: row.content
            for row in members
            if not row.path.startswith(".literate/native-cargo/")
            and row.path != str(PurePosixPath(target.manifest).with_name("Cargo.lock"))
        }
        source[target.manifest] = original
        require(
            generated_source_tree_identity(source)
            == plan.request.source_tree_identity.uri
        )
    else:
        require(
            type(source_index) is list and len(source_index) <= MAX_PROJECTION_FILES
        )
        require(
            [row for row in source_index if row["path"] == target.manifest]
            == [
                {
                    "path": target.manifest,
                    "size": len(original),
                    "digest": original_id.uri,
                }
            ]
        )
    require(digest(original) == original_id)
    rewritten, additions = project_native_cargo_graph(
        graph=graph,
        root_manifest=original,
        root_manifest_path=target.manifest,
        sources=sources,
        coordinate_version=version,
    )
    # Join every portable projected file to the sealed artifact tree when this
    # target exports a source library. An executable instead retains its source
    # manifest through the exact generated source index above.
    if target.library:
        require(len(exports) == 1)
        export = exports[0]
        require(export.component_revision == plan.component_revision)
        require(
            export.dependency_artifact_identities == plan.provider_artifact_identities
        )
        members = read_directory_export(
            reader.read_bytes(ContentIdentity.parse_uri(export.blob.identity)),
            export.blob,
            max_bytes=MAX_PROJECTION_BYTES,
            max_entries=MAX_PROJECTION_FILES,
        )
        same(
            [
                {
                    "path": export.export_id + "/" + row.path,
                    "sha256": digest(row.content).digest,
                }
                for row in sorted(
                    members, key=lambda row: PurePosixPath(row.path).parts
                )
            ],
            [row for row in files if row["path"].startswith(export.export_id + "/")],
        )
        payload = {row.path: row.content for row in members}
        source = {
            path: content
            for path, content in payload.items()
            if not path.startswith(".literate/native-cargo/")
            and ".codegraph" not in PurePosixPath(path).parts
            and path != str(PurePosixPath(target.manifest).with_name("Cargo.lock"))
        }
        source[target.manifest] = original
        require(
            generated_source_tree_identity(source)
            == plan.request.source_tree_identity.uri
        )
        require(payload[target.manifest] == rewritten)
        require(
            payload[str(PurePosixPath(target.manifest).with_name("Cargo.lock"))]
            == lock_bytes
        )
        expected = {row.path: row.content for row in additions}
        require(
            {
                path: value
                for path, value in payload.items()
                if path.startswith(".literate/native-cargo/")
            }
            == expected
        )
    # Cargo reports its package directory as workspace_root for this bounded
    # no-workspace profile. Remove only the locked manifest's relative parents.
    raw_root = metadata["workspace_root"]
    require(type(raw_root) is str and 0 < len(raw_root) <= 4096)
    path_type = (
        PureWindowsPath
        if PureWindowsPath(raw_root).drive or "\\" in raw_root
        else PurePosixPath
    )
    root = path_type(raw_root)
    require(root.is_absolute() and ".." not in root.parts)
    for _ in PurePosixPath(target.manifest).parent.parts:
        root = root.parent
    require(str(root / str(PurePosixPath(target.manifest).parent)) == raw_root)
    metadata_binding = validate_native_cargo_metadata(
        graph=graph,
        root_manifest=original,
        root_manifest_path=target.manifest,
        sources=sources,
        projection_root=root,
        metadata=metadata,
        coordinate_version=version,
    )
    provider_locks = validate_native_cargo_provider_locks(
        graph=graph,
        sources=sources,
        consumer_manifest=original,
        consumer_lock=lock_bytes,
    )
    same(
        evidence,
        {
            "schema": evidence["schema"],
            "graph": graph.to_dict(),
            "original_manifest_identity": original_id.uri,
            "metadata_binding": metadata_binding,
            "provider_locks": provider_locks,
        },
    )

"""Real Cargo builds with fixture generation; inert replay and semantic refusals."""

import hashlib
import json
import shutil
import tempfile
import unittest
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from literate_ai.adapters.directory_artifacts import (
    encode_directory_export,
    read_directory_export,
)
from literate_ai.adapters.lifecycle import standard_cargo as native_builder
from literate_ai.adapters.qualification_capture import (
    QualificationCaptureError,
    QualificationEvidenceReader,
    QualificationEvidenceRecorder,
    verify_qualification_build,
)
from literate_ai.adapters.qualification_cargo import verify_qualification_cargo_build
from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes
from tests.smoke import test_native_cargo_standard as fixture


def identity(content):
    return ContentIdentity.parse_uri("sha256:" + hashlib.sha256(content).hexdigest())


@unittest.skipUnless(
    shutil.which("cargo") and shutil.which("rustc"), "native Rust tools unavailable"
)
class NativeCargoReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.captures = {}
        for mode in ("legacy", "library", "executable", "transitive"):
            version = 1 if mode == "legacy" else 2
            recorder = QualificationEvidenceRecorder(
                max_bytes=64 * 1024 * 1024, max_records=10000
            )
            with (
                tempfile.TemporaryDirectory(prefix="native-cargo-replay-") as temporary,
                ExitStack() as stack,
            ):
                root = Path(temporary)
                if version == 1:
                    # Simulate the historical writer's namespace/record shape.
                    # Cargo itself still runs on those actual projected bytes.
                    project = native_builder.project_native_cargo_graph
                    validate = native_builder.validate_native_cargo_metadata
                    ports_type = native_builder.StandardCargoLifecyclePorts
                    evidence = ports_type._native_cargo_evidence

                    def legacy_evidence(self, *args, original=evidence):
                        value = original(self, *args)
                        return {
                            **value,
                            "schema": "literate-ai/standard-native-cargo-evidence@1",
                        }

                    stack.enter_context(
                        patch.object(
                            native_builder,
                            "project_native_cargo_graph",
                            lambda project=project, **kw: project(
                                **{**kw, "coordinate_version": 1}
                            ),
                        )
                    )
                    stack.enter_context(
                        patch.object(
                            native_builder,
                            "validate_native_cargo_metadata",
                            lambda validate=validate, **kw: validate(
                                **{**kw, "coordinate_version": 1}
                            ),
                        )
                    )
                    stack.enter_context(
                        patch.object(
                            native_builder.StandardCargoLifecyclePorts,
                            "_native_cargo_evidence",
                            legacy_evidence,
                        )
                    )
                ports, execution, candidates, lock = (
                    fixture.NativeCargoStandardTests().system(
                        root,
                        executable=mode in ("executable", "transitive"),
                        transitive=mode == "transitive",
                    )
                )
                ports.retain_evidence_with(recorder)
                built, plans = {}, {}
                pending = list(execution.generation_plans)
                while pending:
                    generation = next(
                        row
                        for row in pending
                        if all(
                            edge.provider_revision in built
                            for edge in row.direct_generation_edges
                        )
                    )
                    pending.remove(generation)
                    candidate = candidates[generation.component_revision]
                    providers = tuple(
                        built[edge.provider_revision].exports[0]
                        for edge in generation.direct_generation_edges
                    )
                    intent = ports.create(
                        execution, generation, candidate, providers, ()
                    )
                    index = ports.index(
                        candidate.component_revision, candidate.tree_identity
                    )
                    plan = ports.finalize(intent, ports.authorize(intent, index))
                    built[generation.component_revision] = ports.build(plan, providers)
                    plans[generation.component_revision] = plan
                output = built[execution.root_revision]
                plan = plans[execution.root_revision]
                for result in built.values():
                    for export in result.exports:
                        recorder.remember_bytes(ports.read_artifact_blob(export.blob))
                manifest = json.loads(
                    (
                        ports.artifact_path(output.exports[0]).parent
                        / "artifact-manifest.json"
                    ).read_bytes()
                )
                contracts = {
                    row.component_revision: row for row in ports.contracts.values()
                }
                entries = recorder.entries
                if version == 1:
                    # Historical packages do not have the new source index or
                    # independently retained original-manifest bytes.
                    before = QualificationEvidenceReader(
                        entries,
                        max_bytes=recorder.max_bytes,
                        max_records=recorder.max_records,
                    )
                    native = before.read_json(
                        identity(
                            (
                                ports.artifact_path(output.exports[0]).parent
                                / ".literate/cargo/native-provider-graph.json"
                            ).read_bytes()
                        )
                    )
                    omitted = {
                        plan.request.source_tree_identity,
                        ContentIdentity.parse_uri(native["original_manifest_identity"]),
                    }
                    entries = tuple(row for row in entries if row[0] not in omitted)
                cls.captures[
                    mode if mode in ("executable", "transitive") else version
                ] = dict(
                    entries=entries,
                    plan=plan,
                    output=output,
                    lock=lock,
                    builds=tuple(
                        (plans[revision], result) for revision, result in built.items()
                    ),
                    contracts=contracts,
                    materials=manifest["provider_materials"],
                    exports={
                        row.identity: row
                        for result in built.values()
                        for row in result.exports
                    },
                )
            if root.exists():
                raise AssertionError(
                    "exclusive native source/build roots did not retire"
                )

    def reader(self, capture, extra=()):
        entries = dict(capture["entries"])
        entries.update((identity(content), content) for content in extra)
        return QualificationEvidenceReader(
            tuple(sorted(entries.items(), key=lambda row: row[0].uri)),
            max_bytes=64 * 1024 * 1024,
            max_records=10000,
        )

    def inputs(self, capture):
        reader = self.reader(capture)
        build = reader.read_json(capture["output"].evidence.build_observation_identity)
        observation = reader.read_json(
            ContentIdentity.parse_uri(build["process_observation_identity"])
        )
        files = reader.read_json(
            ContentIdentity.parse_uri(build["artifact_tree_identity"])
        )["files"]
        return dict(
            reader=reader,
            plan=capture["plan"],
            observation=observation,
            files=files,
            exports=capture["output"].exports,
            provider_exports=capture["exports"],
            provider_materials=capture["materials"],
            current_commands=capture["contracts"],
            current_lock=capture["lock"],
        )

    def modified_payloads(self, capture, **changes):
        inputs = self.inputs(capture)
        reader = inputs["reader"]
        by_path = {
            row["path"]: ContentIdentity.parse_uri("sha256:" + row["sha256"])
            for row in inputs["files"]
        }
        prefix = ".literate/cargo/"
        manifest = reader.read_json(by_path[prefix + "evidence-manifest.json"])
        extra = []
        for filename, value in changes.items():
            content = canonical_json_bytes(value)
            extra.append(content)
            by_path[prefix + filename] = identity(content)
            if filename == "metadata.json":
                process = reader.read_json(
                    ContentIdentity.parse_uri(inputs["observation"]["metadata"])
                )
                process["stdout_identity"] = identity(content).uri
                process_bytes = canonical_json_bytes(process)
                extra.append(process_bytes)
                inputs["observation"]["metadata"] = identity(process_bytes).uri
                manifest["metadata_identity"] = identity(content).uri
        for row in manifest["files"]:
            row["digest"] = by_path[row["path"]].uri
        manifest_bytes = canonical_json_bytes(manifest)
        extra.append(manifest_bytes)
        by_path[prefix + "evidence-manifest.json"] = identity(manifest_bytes)
        inputs["files"] = [
            {"path": row["path"], "sha256": by_path[row["path"]].digest}
            for row in inputs["files"]
        ]
        inputs["reader"] = self.reader(capture, extra)
        return inputs

    def test_both_native_namespaces_replay_after_all_original_roots_retire(self):
        for version, capture in self.captures.items():
            for plan, output in capture["builds"]:
                with (
                    self.subTest(
                        version=version,
                        providers=len(plan.provider_artifact_identities),
                    ),
                    patch.object(
                        Path, "open", side_effect=AssertionError("replay opened a path")
                    ),
                    patch.object(
                        Path,
                        "resolve",
                        side_effect=AssertionError("replay resolved a path"),
                    ),
                    patch(
                        "subprocess.run",
                        side_effect=AssertionError("replay ran a process"),
                    ),
                ):
                    verify_qualification_build(
                        self.reader(capture),
                        plan=plan,
                        build=output.evidence,
                        provider_exports=capture["exports"],
                        current_commands=capture["contracts"],
                        current_lock=capture["lock"],
                    )

    def test_native_replay_requires_independently_current_authority_and_bindings(self):
        capture = self.captures[2]
        for field, replacement in (
            ("current_lock", None),
            ("current_commands", {}),
            ("provider_exports", {}),
            ("provider_materials", []),
        ):
            with (
                self.subTest(field=field),
                self.assertRaises(QualificationCaptureError),
            ):
                verify_qualification_cargo_build(
                    **{**self.inputs(capture), field: replacement}
                )
        inputs = self.inputs(capture)
        materials = deepcopy(inputs["provider_materials"])
        materials[0]["library_consumer_bindings"][0]["capability"] = "unselected"
        with self.assertRaisesRegex(QualificationCaptureError, "cargo-native-mismatch"):
            verify_qualification_cargo_build(
                **{**inputs, "provider_materials": materials}
            )

    def test_rehashed_native_graph_lock_and_schema_substitutions_refuse(self):
        capture = self.captures[2]
        inputs = self.inputs(capture)
        row = next(
            row
            for row in inputs["files"]
            if row["path"].endswith("native-provider-graph.json")
        )
        native = inputs["reader"].read_json(
            ContentIdentity.parse_uri("sha256:" + row["sha256"])
        )
        for kind in ("graph", "lock", "schema", "extra-field"):
            changed = deepcopy(native)
            if kind == "graph":
                changed["graph"]["nodes"][0]["artifact_identity"] = identity(
                    b"other qualified artifact"
                ).uri
            elif kind == "lock":
                changed["provider_locks"][0]["lock_identity"] = identity(
                    b"other provider resolution"
                ).uri
            elif kind == "schema":
                changed["schema"] = "literate-ai/standard-native-cargo-evidence@3"
            else:
                changed["admitted"] = True
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(
                    QualificationCaptureError, "cargo-native-mismatch"
                ),
            ):
                verify_qualification_cargo_build(
                    **self.modified_payloads(
                        capture, **{"native-provider-graph.json": changed}
                    )
                )

    def test_rehashed_metadata_cannot_substitute_native_path_or_alias(self):
        capture = self.captures[2]
        inputs = self.inputs(capture)
        row = next(
            row
            for row in inputs["files"]
            if row["path"] == ".literate/cargo/metadata.json"
        )
        metadata = inputs["reader"].read_json(
            ContentIdentity.parse_uri("sha256:" + row["sha256"])
        )
        for kind in ("path", "alias"):
            changed = deepcopy(metadata)
            if kind == "path":
                provider = next(
                    row for row in changed["packages"] if row["name"] == "beta"
                )
                provider["manifest_path"] += ".unselected"
            else:
                root = next(
                    row
                    for row in changed["resolve"]["nodes"]
                    if row["id"] == changed["resolve"]["root"]
                )
                root["deps"][0]["name"] = "unselected_beta"
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(ValueError, "cargo.provider.metadata_native"),
            ):
                verify_qualification_cargo_build(
                    **self.modified_payloads(capture, **{"metadata.json": changed})
                )

    def test_foreign_windows_metadata_coordinates_remain_inert_values(self):
        # Parser compatibility only: this is not a Windows execution result.
        capture = self.captures[2]
        inputs = self.inputs(capture)
        row = next(
            row
            for row in inputs["files"]
            if row["path"] == ".literate/cargo/metadata.json"
        )
        metadata = inputs["reader"].read_json(
            ContentIdentity.parse_uri("sha256:" + row["sha256"])
        )
        original_root = Path(metadata["workspace_root"]).parent
        foreign_root = PureWindowsPath("Z:/retired/native/projection")
        for package in metadata["packages"]:
            if package.get("source") is None:
                relative = Path(package["manifest_path"]).relative_to(original_root)
                package["manifest_path"] = str(foreign_root.joinpath(*relative.parts))
        metadata["workspace_root"] = str(foreign_root / "source")
        inputs = self.modified_payloads(capture, **{"metadata.json": metadata})
        with (
            patch.object(
                Path, "open", side_effect=AssertionError("replay opened a foreign path")
            ),
            patch.object(
                Path,
                "resolve",
                side_effect=AssertionError("replay resolved a foreign path"),
            ),
        ):
            verify_qualification_cargo_build(**inputs)

    def test_projected_provider_and_root_bytes_must_equal_exact_qualified_source(self):
        capture = self.captures[2]
        inputs = self.inputs(capture)
        export = inputs["exports"][0]
        members = read_directory_export(
            inputs["reader"].read_bytes(
                ContentIdentity.parse_uri(export.blob.identity)
            ),
            export.blob,
            max_bytes=64 * 1024 * 1024,
            max_entries=10000,
        )
        for kind in ("provider", "root"):
            changed_members = tuple(
                replace(row, content=row.content + b"// substituted source\n")
                if (
                    row.path.startswith(".literate/native-cargo/providers/")
                    and row.path.endswith("src/lib.rs")
                    if kind == "provider"
                    else row.path == "source/src/lib.rs"
                )
                else row
                for row in members
            )
            content = encode_directory_export(
                changed_members, max_bytes=64 * 1024 * 1024, max_entries=10000
            )
            blob = replace(
                export.blob, digest=identity(content).digest, size=len(content)
            )
            inputs = self.inputs(capture)
            inputs["exports"] = (replace(export, blob=blob),)
            inputs["reader"] = self.reader(capture, (content,))
            changed = {
                export.export_id + "/" + row.path: identity(row.content).digest
                for row in changed_members
            }
            inputs["files"] = [
                {**row, "sha256": changed.get(row["path"], row["sha256"])}
                for row in inputs["files"]
            ]
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(
                    QualificationCaptureError, "cargo-native-mismatch"
                ),
            ):
                verify_qualification_cargo_build(**inputs)

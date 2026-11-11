"""Stable projection locations are data coordinates, never input admission."""

import hashlib
import json
import unittest
from dataclasses import replace

from literate_ai.adapters.directory_artifacts import DirectoryExportFile
from literate_ai.adapters.lifecycle.native_cargo_projection import (
    original_native_cargo_manifest,
)
from literate_ai.contracts.identity import ContentIdentity, canonical_identity
from literate_ai.contracts.native_cargo_provider_graph import (
    NativeCargoProviderGraph,
    NativeCargoProviderGraphError,
    native_cargo_provider_intent_coordinate,
)
from tests.smoke import test_native_cargo_projection as fixture


def expected_coordinate(node):
    # Authored independently of the projector and its execution-context export.
    return canonical_identity(
        {
            "schema": "literate-ai/native-cargo-provider-coordinate@1",
            **{
                key: value
                for key, value in node.to_dict().items()
                if key != "artifact_identity"
            },
        }
    ).digest


class NativeCargoCoordinateTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.NativeCargoProjectionTests(
            "test_clean_projections_equal_and_original_values_unchanged"
        )
        self.fixture.setUp()

    def project(self, replacement=None, *, coordinate_version=1):
        fixture = self.fixture
        sources = tuple(
            replace(source, node=replacement)
            if replacement is not None
            and source.node.component_revision == replacement.component_revision
            else source
            for source in fixture.sources
        )
        graph = replace(
            fixture.graph,
            nodes=tuple(
                sorted(
                    (source.node for source in sources),
                    key=lambda node: node.component_revision.uri,
                )
            ),
        )
        options = (
            {}
            if coordinate_version == 1
            else {"coordinate_version": coordinate_version}
        )
        return fixture.projection(graph=graph, sources=sources, **options), graph

    @staticmethod
    def directories(projection):
        return {
            row.path.split("/")[3]
            for row in projection[1]
            if row.path.startswith(".literate/native-cargo/providers/")
        }

    def test_locations_match_owned_material_coordinate(self):
        projected, graph = self.project()
        self.assertEqual(
            self.directories(projected),
            {expected_coordinate(node) for node in graph.nodes},
        )

    def test_00_new_export_context_preserves_locations_and_changes_provenance(self):
        original, graph = self.project()
        changed, current = self.project(
            replace(
                self.fixture.beta.node, artifact_identity=fixture.identity("new-grant")
            )
        )
        self.assertEqual(self.directories(original), self.directories(changed))
        self.assertEqual(original[0], changed[0])
        records = [
            next(row for row in value[1] if row.path.endswith("projection.json"))
            for value in (original, changed)
        ]
        self.assertNotEqual(records[0].content, records[1].content)
        self.assertEqual(json.loads(records[1].content)["graph"], current.to_dict())
        self.assertNotEqual(graph.identity, current.identity)

    def test_changed_source_or_import_material_changes_coordinate(self):
        original, _ = self.project()
        for field in ("source_tree_identity", "import_surface_identity"):
            with self.subTest(field=field):
                changed, _ = self.project(
                    replace(
                        self.fixture.beta.node, **{field: fixture.identity("changed")}
                    )
                )
                self.assertNotEqual(
                    self.directories(original), self.directories(changed)
                )

    def test_same_revision_conflicting_material_refuses(self):
        graph = self.fixture.graph
        original = self.fixture.beta.node
        conflict = replace(
            original,
            artifact_identity=fixture.identity("conflicting-export"),
            source_tree_identity=fixture.identity("conflicting-source"),
            import_surface_identity=fixture.identity("conflicting-interface"),
            package="other_package",
        )
        with self.assertRaisesRegex(
            NativeCargoProviderGraphError, "duplicate_provider"
        ):
            NativeCargoProviderGraph(
                graph.root_revision,
                tuple(
                    sorted(
                        (*graph.nodes, conflict),
                        key=lambda node: node.component_revision.uri,
                    )
                ),
                graph.edges,
            )

    def test_intent_coordinate_is_known_before_fresh_generated_material(self):
        original, graph = self.project(coordinate_version=2)
        changed, current = self.project(
            replace(
                self.fixture.beta.node,
                artifact_identity=fixture.identity("fresh export"),
                source_tree_identity=fixture.identity("fresh generated implementation"),
            ),
            coordinate_version=2,
        )
        # Authored intent is available before either generator emits source.
        expected = {
            canonical_identity(
                {
                    "schema": "literate-ai/native-cargo-provider-coordinate@2",
                    "component_revision": node.component_revision.uri,
                    "import_surface_identity": node.import_surface_identity.uri,
                    "package": node.package,
                    "version": node.version,
                }
            ).digest
            for node in graph.nodes
        }
        self.assertEqual(self.directories(original), expected)
        self.assertEqual(self.directories(changed), expected)
        self.assertNotEqual(graph.identity, current.identity)
        records = [
            next(row for row in value[1] if row.path.endswith("projection.json"))
            for value in (original, changed)
        ]
        self.assertNotEqual(records[0].content, records[1].content)
        self.assertEqual(
            json.loads(records[1].content)["schema"],
            "literate-ai/native-cargo-projection@2",
        )

    def test_namespace_can_be_authored_without_a_generated_node(self):
        # Only locked authoring inputs exist here: no source, manifest or export.
        intent = {
            "component_revision": fixture.identity("locked beta revision"),
            "import_surface_identity": fixture.identity("locked beta surface"),
            "package": "beta",
            "version": "1.0.0",
        }
        coordinate = native_cargo_provider_intent_coordinate(**intent)
        self.assertEqual(
            coordinate,
            canonical_identity(
                {
                    "schema": "literate-ai/native-cargo-provider-coordinate@2",
                    **{
                        key: value.uri if isinstance(value, ContentIdentity) else value
                        for key, value in intent.items()
                    },
                }
            ),
        )
        for field, replacement in (
            ("component_revision", fixture.identity("new revision")),
            ("import_surface_identity", fixture.identity("new surface")),
            ("package", "new_beta"),
            ("version", "1.0.1"),
        ):
            with self.subTest(field=field):
                self.assertNotEqual(
                    native_cargo_provider_intent_coordinate(
                        **{**intent, field: replacement}
                    ),
                    coordinate,
                )

    def test_fresh_manifest_and_source_keep_namespace_but_change_full_material(self):
        original, graph = self.project(coordinate_version=2)
        beta = self.fixture.beta
        manifest = b"# independently generated formatting\n" + beta.original_manifest
        node = replace(
            beta.node,
            original_manifest_identity=ContentIdentity.parse_uri(
                "sha256:" + hashlib.sha256(manifest).hexdigest()
            ),
            source_tree_identity=fixture.identity("new source and manifest"),
            artifact_identity=fixture.identity("new qualified export"),
        )
        fresh = replace(
            beta,
            node=node,
            original_manifest=manifest,
            files=tuple(
                replace(row, content=manifest)
                if row.path == beta.manifest
                else replace(row, content=row.content + b"// fresh implementation\n")
                for row in beta.files
            ),
        )
        self.fixture.sources = (self.fixture.alpha, fresh)
        changed, current = self.project(node, coordinate_version=2)
        self.assertEqual(self.directories(original), self.directories(changed))
        self.assertEqual(original[0], changed[0])
        self.assertNotEqual(original[1], changed[1])
        self.assertNotEqual(graph.identity, current.identity)
        self.assertNotEqual(beta.node.projection_identity, node.projection_identity)

    def test_both_projection_versions_recover_original_and_default_stays_v1(self):
        default, _ = self.project()
        self.assertEqual(default, self.fixture.projection(coordinate_version=1))
        for version in (1, 2):
            with self.subTest(version=version):
                manifest, additions = self.fixture.projection(
                    coordinate_version=version
                )
                files = (
                    DirectoryExportFile("source/Cargo.toml", manifest, 0o644),
                    *additions,
                )
                self.assertEqual(
                    original_native_cargo_manifest(
                        files, "source/Cargo.toml", self.fixture.root
                    ),
                    self.fixture.original,
                )
                # Forward schema names cannot silently acquire old semantics.
                changed = tuple(
                    replace(
                        row,
                        content=row.content.replace(
                            f"native-cargo-projection@{version}".encode(),
                            b"native-cargo-projection@3",
                        ),
                    )
                    if row.path.endswith("projection.json")
                    else row
                    for row in files
                )
                with self.assertRaisesRegex(
                    NativeCargoProviderGraphError, "projection_record"
                ):
                    original_native_cargo_manifest(
                        changed, "source/Cargo.toml", self.fixture.root
                    )

    def test_unknown_or_boolean_coordinate_versions_refused(self):
        for version in (True, False, 0, 3, "2", None):
            with (
                self.subTest(version=version),
                self.assertRaisesRegex(
                    NativeCargoProviderGraphError, "coordinate_version"
                ),
            ):
                self.fixture.projection(coordinate_version=version)

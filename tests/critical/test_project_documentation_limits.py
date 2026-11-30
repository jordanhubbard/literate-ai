"""Project-scoped documentation byte budget: contract, schema and enforcement."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from literate_ai.adapters.project_validation import (
    ProjectValidationError,
    _documentation_catalog,
)
from literate_ai.contracts.identity import canonical_json_bytes
from literate_ai.contracts.projects import (
    LEGACY_PROJECT_DEFINITION_SCHEMA,
    ProjectDefinition,
    ProjectDocumentationLimits,
)
from literate_ai.projects import (
    DEFAULT_MAXIMUM_DOCUMENTATION_DEPTH,
    DEFAULT_MAXIMUM_DOCUMENTATION_ENTRIES,
    DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES,
    DEFAULT_MAXIMUM_DOCUMENTATION_FILES,
    DEFAULT_MAXIMUM_DOCUMENTATION_TOTAL_BYTES,
    ProjectError,
    documentation_files,
    documentation_total_byte_limit,
)
from tests.support.fixtures_test_schema_catalog import SchemaCatalog

ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
SCHEMA = "literate-ai/project-documentation-limits@1"

# A manifest that predates documentation_limits. The identity and canonical
# serialization digest below were computed by the framework before the field
# existed; they must never drift for a manifest that omits it.
LEGACY_MANIFEST: dict[str, object] = {
    "schema": "urn:literate-ai:schema:v2:project-definition",
    "project_id": "documentation-budget-fixture",
    "version": "1.0.0",
    "profile": "canonical",
    "agent_skill": "SKILL.md",
    "component_roots": [],
    "flavor_roots": [],
    "skill_roots": [],
    "workflow_roots": [],
    "routing_roots": [],
    "documentation_roots": ["docs"],
    "source_intelligence": {
        "schema": "urn:literate-ai:schema:v1:project-source-intelligence-policy",
        "provider_id": "none",
        "command": None,
        "minimum_version": None,
        "artifact_path": None,
        "stages": {
            stage: "off"
            for stage in (
                "project-maintenance",
                "source-generation",
                "cache-consumption",
                "source-to-specification",
                "repository-source-admission",
                "structural-review",
            )
        },
        "artifact_publication": "metadata-only",
    },
}
LEGACY_IDENTITY = (
    "sha256:e140f3936dfdf0d5f112a2ec3f60b9e58801e2c85d9867d03cbfc3355e0c2319"
)


def budget(total_bytes: int) -> ProjectDocumentationLimits:
    return ProjectDocumentationLimits(total_bytes=total_bytes)


def _project(root: Path, limits: ProjectDocumentationLimits | None):
    return SimpleNamespace(
        root=root,
        roots=lambda _: (root / "docs",),
        agent_skill=root / "SKILL.md",
        definition=SimpleNamespace(
            agent_skill="SKILL.md",
            framework_directory=None,
            documentation_limits=limits,
        ),
    )


def _sparse(path: Path, size: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.truncate(size)


class ProjectDocumentationLimitsContractTests(unittest.TestCase):
    def test_absent_field_preserves_legacy_serialization_and_identity(self):
        definition = ProjectDefinition.from_dict(copy.deepcopy(LEGACY_MANIFEST))
        self.assertIsNone(definition.documentation_limits)
        self.assertNotIn("documentation_limits", definition.to_dict())
        self.assertEqual(definition.identity.uri, LEGACY_IDENTITY)
        self.assertEqual(
            "sha256:"
            + hashlib.sha256(canonical_json_bytes(definition.to_dict())).hexdigest(),
            LEGACY_IDENTITY,
        )

    def test_opt_in_roundtrips_schema_and_binds_identity(self):
        original = ProjectDefinition.from_dict(copy.deepcopy(LEGACY_MANIFEST))
        enlarged = replace(original, documentation_limits=budget(128 * MIB))
        self.assertNotEqual(enlarged.identity, original.identity)
        value = enlarged.to_dict()
        self.assertEqual(
            value["documentation_limits"],
            {"schema": SCHEMA, "total_bytes": 128 * MIB},
        )
        self.assertEqual(ProjectDefinition.from_dict(value), enlarged)
        SchemaCatalog().validate(enlarged.SCHEMA, value)
        self.assertEqual(
            replace(enlarged, documentation_limits=None).to_dict(), original.to_dict()
        )
        self.assertEqual(
            replace(enlarged, documentation_limits=None).identity.uri, LEGACY_IDENTITY
        )

    def test_repository_manifest_declares_finite_budget(self):
        definition = ProjectDefinition.from_dict(
            json.loads((ROOT / "literate.project.json").read_text())
        )
        self.assertEqual(definition.documentation_limits, budget(128 * MIB))
        self.assertIsNone(definition.scale_limits)
        SchemaCatalog().validate(definition.SCHEMA, definition.to_dict())

    def test_invalid_values_are_refused_by_contract_and_schema(self):
        catalog = SchemaCatalog()
        for bad in (
            True,
            False,
            0,
            -1,
            -128 * MIB,
            1.5,
            float(128 * MIB),
            "134217728",
            None,
            [128 * MIB],
            2 * MIB - 1,
            1024 * MIB + 1,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    budget(bad)  # type: ignore[arg-type]
                manifest = copy.deepcopy(LEGACY_MANIFEST)
                manifest["documentation_limits"] = {
                    "schema": SCHEMA,
                    "total_bytes": bad,
                }
                with self.assertRaises(ValueError):
                    ProjectDefinition.from_dict(manifest)
                with self.assertRaises(AssertionError):
                    catalog.validate(ProjectDefinition.SCHEMA, manifest)

    def test_bounds_inclusive(self):
        original = ProjectDefinition.from_dict(copy.deepcopy(LEGACY_MANIFEST))
        for total in (2 * MIB, 1024 * MIB):
            with self.subTest(total=total):
                self.assertEqual(budget(total).total_bytes, total)
                SchemaCatalog().validate(
                    ProjectDefinition.SCHEMA,
                    replace(original, documentation_limits=budget(total)).to_dict(),
                )

    def test_unknown_missing_or_misversioned_fields_are_refused(self):
        for limits in (
            {"schema": SCHEMA, "total_bytes": 128 * MIB, "per_file_bytes": 1},
            {"schema": SCHEMA},
            {"total_bytes": 128 * MIB},
            {
                "schema": "literate-ai/project-documentation-limits@2",
                "total_bytes": 128 * MIB,
            },
            128 * MIB,
        ):
            with self.subTest(limits=limits):
                manifest = copy.deepcopy(LEGACY_MANIFEST)
                manifest["documentation_limits"] = limits
                with self.assertRaises(ValueError):
                    ProjectDefinition.from_dict(manifest)
        with self.assertRaises(ValueError):
            replace(
                ProjectDefinition.from_dict(copy.deepcopy(LEGACY_MANIFEST)),
                documentation_limits={"schema": SCHEMA, "total_bytes": 128 * MIB},
            )

    def test_legacy_v1_reader_does_not_admit_documentation_limits(self):
        manifest = {
            "schema": LEGACY_PROJECT_DEFINITION_SCHEMA,
            "project_id": "legacy",
            "version": "1.0.0",
            "profile": "canonical",
            "agent_skill": "SKILL.md",
            "component_roots": [],
            "flavor_roots": [],
            "skill_roots": [],
            "workflow_roots": [],
            "routing_roots": [],
            "documentation_roots": ["docs"],
            "source_index": {
                "schema": "urn:literate-ai:schema:v1:project-source-index-requirement",
                "provider_id": "none",
                "command": None,
                "minimum_version": None,
                "index_path": None,
            },
            "documentation_limits": {"schema": SCHEMA, "total_bytes": 128 * MIB},
        }
        with self.assertRaisesRegex(ValueError, "documentation limits"):
            ProjectDefinition.from_dict(manifest)


class DocumentationBudgetEnforcementTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "docs").mkdir()
        (self.root / "SKILL.md").write_text("Read [guide](docs/README.md).\n")

    def _fill(
        self, total: int, *, chunk: int = DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES
    ):
        index = 0
        remaining = total
        while remaining:
            size = min(chunk, remaining)
            _sparse(self.root / "docs" / f"asset-{index:03d}.bin", size)
            remaining -= size
            index += 1

    def _refused(self, limits, message):
        with self.assertRaises(ProjectError) as rejected:
            documentation_files(_project(self.root, limits))
        self.assertEqual(rejected.exception.code, "project.documentation_limit")
        self.assertIn(message, rejected.exception.message)

    def test_limit_resolution(self):
        self.assertEqual(
            documentation_total_byte_limit(SimpleNamespace()),
            DEFAULT_MAXIMUM_DOCUMENTATION_TOTAL_BYTES,
        )
        self.assertEqual(
            documentation_total_byte_limit(_project(self.root, None)),
            64 * MIB,
        )
        self.assertEqual(
            documentation_total_byte_limit(_project(self.root, budget(128 * MIB))),
            128 * MIB,
        )

    def test_default_ceiling_admits_exactly_64_mib_and_refuses_one_byte_more(self):
        self.assertEqual(DEFAULT_MAXIMUM_DOCUMENTATION_TOTAL_BYTES, 64 * MIB)
        self._fill(64 * MIB)
        self.assertEqual(len(documentation_files(_project(self.root, None))), 4)
        _sparse(self.root / "docs" / "overflow.bin", 1)
        self._refused(None, "total byte limit")
        # Without any definition at all the framework default still applies.
        with self.assertRaises(ProjectError):
            documentation_files(
                SimpleNamespace(root=self.root, roots=lambda _: (self.root / "docs",))
            )

    def test_declared_budget_boundary_admits_exactly_and_refuses_one_byte_more(self):
        self._fill(128 * MIB)
        paths = documentation_files(_project(self.root, budget(128 * MIB)))
        self.assertEqual(len(paths), 8)
        self._refused(None, "total byte limit")
        _sparse(self.root / "docs" / "overflow.bin", 1)
        self._refused(budget(128 * MIB), "total byte limit")
        self.assertEqual(
            len(documentation_files(_project(self.root, budget(128 * MIB + 1)))), 9
        )

    def test_declared_budget_may_tighten_below_default(self):
        self._fill(2 * MIB)
        self.assertEqual(
            len(documentation_files(_project(self.root, budget(2 * MIB)))), 1
        )
        _sparse(self.root / "docs" / "overflow.bin", 1)
        self._refused(budget(2 * MIB), "total byte limit")

    def test_per_file_bound_is_independent_of_declared_budget(self):
        _sparse(
            self.root / "docs" / "large.bin",
            DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES + 1,
        )
        self._refused(budget(1024 * MIB), "per-file byte limit")

    def test_file_count_bound_is_independent_of_declared_budget(self):
        for index in range(DEFAULT_MAXIMUM_DOCUMENTATION_FILES + 1):
            (self.root / "docs" / f"f{index:04d}.md").write_bytes(b"")
        self._refused(budget(1024 * MIB), "too many files")

    def test_entry_bound_is_independent_of_declared_budget(self):
        for index in range(DEFAULT_MAXIMUM_DOCUMENTATION_ENTRIES + 1):
            (self.root / "docs" / f"d{index:04d}").mkdir()
        self._refused(budget(1024 * MIB), "too many filesystem entries")

    def test_depth_and_path_bounds_are_independent_of_declared_budget(self):
        deep = self.root / "docs"
        for _ in range(DEFAULT_MAXIMUM_DOCUMENTATION_DEPTH + 1):
            deep /= "d"
        deep.mkdir(parents=True)
        self._refused(budget(1024 * MIB), "portable limits")

    def test_symbolic_links_remain_refused_with_declared_budget(self):
        (self.root / "outside.md").write_text("x\n")
        os.symlink(self.root / "outside.md", self.root / "docs" / "link.md")
        with self.assertRaises(ProjectError) as rejected:
            documentation_files(_project(self.root, budget(1024 * MIB)))
        self.assertEqual(rejected.exception.code, "project.documentation_invalid")


class DocumentationCaptureBudgetTests(unittest.TestCase):
    def _fixture(self, total: int) -> Path:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        docs = root / "docs"
        docs.mkdir()
        (root / "SKILL.md").write_text("Read [guide](docs/README.md).\n")
        names = []
        remaining = total
        while remaining:
            size = min(DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES, remaining)
            name = f"asset-{len(names):03d}.bin"
            _sparse(docs / name, size)
            names.append(name)
            remaining -= size
        (docs / "README.md").write_text(
            "# Guide\n\n" + "".join(f"- [{name}]({name})\n" for name in names)
        )
        return root

    def test_validation_capture_hashes_every_asset_within_declared_budget(self):
        root = self._fixture(96 * MIB)
        with self.assertRaises(ProjectValidationError) as rejected:
            _documentation_catalog(_project(root, None))
        self.assertEqual(rejected.exception.code, "project.documentation_limit")
        catalog = _documentation_catalog(_project(root, budget(128 * MIB)))
        contents = catalog["asset_contents"]
        self.assertEqual(len(contents), 6)
        self.assertEqual(len(catalog["assets"]), 6)
        zero = hashlib.sha256(b"\0" * (16 * MIB)).hexdigest()
        for content in contents.values():
            self.assertEqual(hashlib.sha256(content).hexdigest(), zero)


if __name__ == "__main__":
    unittest.main()

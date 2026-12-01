"""S1a: provenance-bound canonical catalog replacement authority.

Owner-level admission over modeled inputs, the distribution's REAL packaged
replacement resources (no Git; altered-resource and altered-provenance copies),
the composer's exact catalog/content agreement, and the ordinary classifier's
durability rule. The composed journeys run on published 1.3.1 projects
(``tests/e2e/test_legacy_131_catalog_replacement.py``). CURRENT source, NOT
native-platform qualification.

Identity binding: the project's own installed framework, proven by its
initialization-origin revision plus the lineage node, NOT the running
framework identity.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.adapters import project_layout_catalog_replacement as authority
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import (
    CatalogImport,
    CatalogImportFile,
    CatalogImportsFile,
    CatalogImportSource,
    ProjectInitializationOrigin,
    RepositoryLineage,
    RepositoryLineageNode,
    RepositoryParentReference,
    RepositoryParentSelection,
)
from tests.support.fixtures_test_repository_lineage import identity

_KEY = ("skill", "agent/checkout-git-repository")
_ROOT = "skills/agent/checkout-git-repository"
_SKILL = f"{_ROOT}/SKILL.md"
_SCRIPT = f"{_ROOT}/scripts/checkout.py"
_YAML = f"{_ROOT}/agents/openai.yaml"
_REPO = Path(__file__).resolve().parents[2]
_LITERAL = b"\nRun `python skills/agent/checkout-git-repository/scripts/checkout.py`.\n"
_CURRENT_URL = "https://example.test/literate-ai.git"


_REVIEWED_IDENTITY = next(iter(authority.REVIEWED_SOURCE_IDENTITIES))


def _sha(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _reviewed() -> dict[str, bytes]:
    return {path: (_REPO / path).read_bytes() for path in (_SKILL, _SCRIPT, _YAML)}


def _earlier() -> dict[str, bytes]:
    """The earlier release's bytes: the literal invocation in SKILL.md and a
    different script; the agent metadata unchanged."""
    reviewed = _reviewed()
    return {
        _SKILL: reviewed[_SKILL] + _LITERAL,
        _SCRIPT: reviewed[_SCRIPT] + b"\n# earlier release\n",
        _YAML: reviewed[_YAML],
    }


def _framework_node() -> RepositoryLineageNode:
    from tests.support.fixtures_test_repository_updates import origin

    return RepositoryLineageNode(
        "literate-ai",
        identity("4"),
        "https://example.test/literate-ai-release.git",
        "v1.3.1",
        origin().git_revision,
        RepositoryParentSelection.root(),
        (),
    )


def _lineage(node) -> RepositoryLineage:
    selection = RepositoryParentSelection.inherit(
        (RepositoryParentReference(node.repository_url, node.requested_revision),)
    )
    return RepositoryLineage(selection, (node,), (node.identity,))


def _current(revision: str) -> ProjectInitializationOrigin:
    return ProjectInitializationOrigin(_CURRENT_URL, revision, "literate-ai", "0.2.0")


def _provenance(**changes) -> bytes:
    record = {
        "schema": authority.PROVENANCE_SCHEMA,
        "project_id": "literate-ai",
        "project_identity": _REVIEWED_IDENTITY,
        "items": {f"{_KEY[0]}:{_KEY[1]}": dict(authority.REVIEWED[_KEY])},
        **changes,
    }
    return json.dumps(record).encode()


class _Tree:
    def __init__(self, files, revision="c" * 40, provenance=None):
        self.origin = _current(revision)
        self.files = {**files, authority.PROVENANCE: provenance or _provenance()}

    def file(self, path):
        content = self.files.get(path)
        return None if content is None else (content, False)


class ReplacementAuthorityOwnerTests(unittest.TestCase):
    """Owner-level admission (pure inputs, modeled tree)."""

    def setUp(self):
        from tests.support.fixtures_test_repository_updates import origin

        self.node = _framework_node()
        self.lineage = _lineage(self.node)
        self.origin = origin()
        self.earlier = _earlier()
        self.source = CatalogImportSource(
            "literate-ai",
            self.node.project_identity.uri,
            f"git:{self.node.repository_url}@{self.node.resolved_revision}",
            (),
        )

    def imports(self, source=None, name=_KEY[1]):
        return CatalogImportsFile(
            (
                CatalogImport(
                    "skill",
                    name,
                    source or self.source,
                    tuple(
                        CatalogImportFile(path, _sha(content))
                        for path, content in sorted(self.earlier.items())
                    ),
                    "2026-01-01T00:00:00+00:00",
                ),
            )
        )

    def admit(self, imports=None, origin=None, tree=None, read=None, key=_KEY):
        tree = _Tree(_reviewed()) if tree is None else tree
        with patch.object(authority, "installed_framework_tree", lambda: tree):
            return authority.reviewed_catalog_replacements(
                read or self.earlier.get,
                imports or self.imports(),
                self.lineage,
                origin or self.origin,
                candidates=(key,),
            )

    def refused(self, **options):
        replacements, refusals = self.admit(**options)
        self.assertEqual(replacements, ())
        self.assertEqual(len(refusals), 1, refusals)
        return refusals[0][2]

    def test_reviewed_item_from_the_projects_own_framework_is_admitted(self):
        replacements, refusals = self.admit()
        self.assertEqual(refusals, ())
        (value,) = replacements
        self.assertEqual(value.origin, self.source)
        self.assertEqual(value.source.ref, f"git:{_CURRENT_URL}@{'c' * 40}")
        self.assertEqual(value.source.project_identity, _REVIEWED_IDENTITY)
        rows = authority.public_rows(replacements, "litai/")
        self.assertEqual(
            {row["path"] for row in rows}, {"litai/" + _SKILL, "litai/" + _SCRIPT}
        )
        self.assertEqual(authority.decode_public_rows(rows), rows)
        replaced = authority.replaced_imports(self.imports(), replacements)
        self.assertEqual(replaced.imports[0].source, value.source)

    def test_contained_record_paths_are_the_same_reviewed_item(self):
        """journeyG (DEV): after catalog placement the relocated record names
        root-relative ``litai/...`` paths; the content owner's re-admission
        and the durable recognition use the same reviewed pins."""
        prefixed = CatalogImportsFile(
            tuple(
                replace(
                    item,
                    files=tuple(
                        replace(row, path="litai/" + row.path) for row in item.files
                    ),
                )
                for item in self.imports().imports
            )
        )
        read = {"litai/" + path: data for path, data in self.earlier.items()}.get
        replacements, refusals = self.admit(imports=prefixed, read=read)
        self.assertEqual(refusals, ())
        (value,) = replacements
        self.assertEqual(
            {row.path for row in value.files},
            {"litai/" + path for path in authority.REVIEWED[_KEY]},
        )
        replaced = authority.replaced_imports(prefixed, replacements)
        owned = authority.replacement_owned_paths(replaced, self.lineage, _CURRENT_URL)
        self.assertEqual(owned, {"litai/" + path for path in authority.REVIEWED[_KEY]})
        mixed = CatalogImportsFile(
            tuple(
                replace(item, files=(*item.files[:1], *prefixed.imports[0].files[1:]))
                for item in self.imports().imports
            )
        )
        self.assertIn("file set", self.refused(imports=mixed))

    def test_foreign_provenance_is_refused(self):
        foreign = CatalogImportSource(
            "literate-ai",
            identity("9").uri,
            self.source.ref,
            (),
        )
        self.assertIn(
            "own installed framework", self.refused(imports=self.imports(foreign))
        )
        other_url = CatalogImportSource(
            "literate-ai",
            self.source.project_identity,
            f"git:https://example.test/fork.git@{self.node.resolved_revision}",
            (),
        )
        self.assertIn(
            "own installed framework", self.refused(imports=self.imports(other_url))
        )

    def test_changed_origin_revision_is_refused(self):
        changed = ProjectInitializationOrigin(
            self.origin.repository_url,
            "d" * 40,
            self.origin.distribution_name,
            self.origin.distribution_version,
        )
        self.assertIn("own installed framework", self.refused(origin=changed))

    def test_changed_replacement_bytes_are_refused(self):
        changed = {**_reviewed(), _SKILL: _reviewed()[_SKILL] + b"\nchanged\n"}
        self.assertIn("reviewed bytes", self.refused(tree=_Tree(changed)))

    def test_changed_project_bytes_are_refused(self):
        local = {**self.earlier, _SKILL: self.earlier[_SKILL] + b"\nlocal\n"}
        self.assertIn("recorded import", self.refused(read=local.get))

    def test_item_outside_the_reviewed_set_is_refused(self):
        name = "agent/other-skill"
        self.assertIn(
            "outside the reviewed",
            self.refused(imports=self.imports(name=name), key=("skill", name)),
        )

    def test_public_row_outside_the_reviewed_set_does_not_decode(self):
        replacements, _refusals = self.admit()
        (row, *_rest) = authority.public_rows(replacements, "litai/")
        for changed in (
            {**row, "after": _sha(b"other")},
            {**row, "item": "skill:agent/other-skill"},
            {**row, "path": "litai/skills/agent/other-skill/SKILL.md"},
        ):
            with self.assertRaises(ProjectLayoutPlanError):
                authority.decode_public_rows([changed])


class ReplacementComposerRequirementTests(unittest.TestCase):
    """The composer's exact catalog-bound/content-written agreement."""

    ROW = {
        "kind": authority.KIND,
        "path": "litai/" + _SKILL,
        "before": _sha(b"before"),
        "after": _sha(b"after"),
    }

    def planned(self, content_rows, catalog_owner="catalog"):
        write = {
            "path": self.ROW["path"],
            "before": self.ROW["before"],
            "after": self.ROW["after"],
            "proof": "catalog-replacement",
            "mode": 0o644,
        }
        provenance = {
            "path": "litai/.literate/imports.json",
            "before": "x",
            "after": "y",
            "proof": "provenance",
        }
        rows = [
            write if row == "write" else provenance if row == "provenance" else row
            for row in content_rows
        ]
        return [
            SimpleNamespace(owner=catalog_owner, effects=(dict(self.ROW),)),
            SimpleNamespace(owner="content", effects=tuple(rows)),
        ]

    def codes(self, planned):
        return [
            row["code"] for row in composer._catalog_replacement_requirements(planned)
        ]

    def test_exact_written_replacement_with_provenance_is_admitted(self):
        self.assertEqual(self.codes(self.planned(["write", "provenance"])), [])

    def test_unwritten_or_changed_replacement_blocks(self):
        self.assertEqual(
            self.codes(self.planned(["provenance"])),
            ["project.layout.catalog_replacement_unwritten"],
        )
        self.assertEqual(
            self.codes(self.planned(["write"])),
            ["project.layout.catalog_replacement_unwritten"],
        )
        changed = {
            "path": self.ROW["path"],
            "before": self.ROW["before"],
            "after": _sha(b"other"),
            "proof": "catalog-replacement",
        }
        self.assertIn(
            "project.layout.catalog_replacement_unwritten",
            self.codes(self.planned([changed, "provenance"])),
        )

    def test_naked_content_replacement_blocks(self):
        naked = {
            "path": "litai/" + _SCRIPT,
            "before": "a",
            "after": "b",
            "proof": "catalog-replacement",
        }
        self.assertIn(
            "project.layout.catalog_replacement_unbound",
            self.codes(self.planned(["write", "provenance", naked])),
        )

    def test_replacement_row_from_a_foreign_owner_refuses(self):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer._catalog_replacement_requirements(
                self.planned(["write", "provenance"], catalog_owner="framework")
            )
        self.assertEqual(raised.exception.code, "project.layout.closure_changed")


class PackagedReplacementResourceTests(unittest.TestCase):
    """The installed distribution's packaged resources (read through the
    bounded capture owner; no Git), and their altered copies."""

    def setUp(self):
        import shutil

        from literate_ai.adapters import project_layout_framework_resources as res

        self.packaged = Path(res._INITIALIZER_FILE).parent.parent / authority.RESOURCE
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.copy = Path(temporary.name) / authority.RESOURCE
        shutil.copytree(self.packaged, self.copy)
        self.owner = ReplacementAuthorityOwnerTests("run")
        self.owner.setUp()

    def admit(self, root):
        real = authority.installed_framework_tree

        def tree():
            return real(origin=_current("e" * 40), resource_root=root)

        with patch.object(authority, "installed_framework_tree", tree):
            return authority.reviewed_catalog_replacements(
                self.owner.earlier.get,
                self.owner.imports(),
                self.owner.lineage,
                self.owner.origin,
                candidates=(_KEY,),
            )

    def test_packaged_bytes_are_the_repository_catalog_and_reviewed_pins(self):
        tree = authority.installed_framework_tree(origin=_current("e" * 40))
        for path, content in _reviewed().items():
            self.assertEqual(tree.file(path), (content, False), path)
            self.assertEqual(_sha(content), authority.REVIEWED[_KEY][path])
        record = json.loads(tree.file(authority.PROVENANCE)[0])
        self.assertEqual(
            record["project_identity"],
            _sha((_REPO / "literate.project.json").read_bytes()),
        )
        self.assertIn(record["project_identity"], authority.REVIEWED_SOURCE_IDENTITIES)
        replacements, refusals = self.admit(self.packaged)
        self.assertEqual(refusals, ())
        (value,) = replacements
        self.assertEqual(value.source.ref, f"git:{_CURRENT_URL}@{'e' * 40}")
        self.assertEqual(value.source.project_identity, record["project_identity"])

    def test_altered_packaged_resource_is_refused(self):
        target = self.copy / _SKILL
        target.write_bytes(target.read_bytes() + b"\naltered\n")
        replacements, refusals = self.admit(self.copy)
        self.assertEqual(replacements, ())
        self.assertIn("reviewed bytes", refusals[0][2])

    def test_altered_packaged_provenance_is_refused(self):
        target = self.copy / authority.PROVENANCE
        record = json.loads(target.read_bytes())
        for changed in (
            {**record, "project_id": "other-framework"},
            {
                **record,
                "items": {
                    key: {**value, _SKILL: _sha(b"other")}
                    for key, value in record["items"].items()
                },
            },
            {**record, "project_identity": "not-an-identity"},
        ):
            target.write_text(json.dumps(changed))
            replacements, refusals = self.admit(self.copy)
            self.assertEqual(replacements, ())
            self.assertIn("provenance", refusals[0][2])

    def test_missing_packaged_resources_admit_nothing(self):
        replacements, refusals = self.admit(self.copy.parent / "absent")
        self.assertEqual(replacements, ())
        self.assertIn("packages no reviewed replacement", refusals[0][2])

    def test_equivalent_repository_spelling_is_the_same_framework(self):
        """The recorded import's repository spelling is compared through the
        repository-origin normalization authority, not exact strings."""
        node = _framework_node()
        github = RepositoryLineageNode(
            node.project_id,
            node.project_identity,
            "https://github.com/example/literate-ai",
            node.requested_revision,
            node.resolved_revision,
            node.parent_selection,
            node.parents,
        )
        self.owner.lineage = _lineage(github)
        self.owner.source = CatalogImportSource(
            "literate-ai",
            node.project_identity.uri,
            f"git:git@github.com:example/literate-ai.git@{node.resolved_revision}",
            (),
        )
        replacements, refusals = self.admit(self.packaged)
        self.assertEqual(refusals, ())
        self.assertEqual(len(replacements), 1)


class ReplacementDurabilityTests(unittest.TestCase):
    """The ordinary classifier keeps an APPLIED reviewed replacement as local
    authority (never an upstream rollback to the unchanged parent's bytes)."""

    def setUp(self):
        self.node = _framework_node()
        self.lineage = _lineage(self.node)

    def imports(self, source, identities):
        return CatalogImportsFile(
            (
                CatalogImport(
                    "skill",
                    _KEY[1],
                    source,
                    tuple(
                        CatalogImportFile(path, value)
                        for path, value in sorted(identities.items())
                    ),
                    "2026-01-01T00:00:00+00:00",
                ),
            )
        )

    def test_applied_replacement_record_owns_its_paths(self):
        source = CatalogImportSource(
            "literate-ai", _REVIEWED_IDENTITY, f"git:{_CURRENT_URL}@{'c' * 40}", ()
        )
        owned = authority.replacement_owned_paths(
            self.imports(source, dict(authority.REVIEWED[_KEY])),
            self.lineage,
            _CURRENT_URL,
        )
        self.assertEqual(owned, frozenset(authority.REVIEWED[_KEY]))

    def test_same_repository_other_revision_is_owned(self):
        """Codex int11 counter: the replacement's framework repository IS the
        lineage node's (same canonical URL), at another revision. URL-only
        lineage matching would call it inherited; exact-node matching keeps it
        an applied replacement (owned), while the historical record is not."""
        same = CatalogImportSource(
            "literate-ai",
            _REVIEWED_IDENTITY,
            f"git:{self.node.repository_url}@{'c' * 40}",
            (),
        )
        imports = self.imports(same, dict(authority.REVIEWED[_KEY]))
        self.assertEqual(
            authority.replacement_owned_paths(
                imports, self.lineage, self.node.repository_url
            ),
            frozenset(authority.REVIEWED[_KEY]),
        )
        from literate_ai.adapters.repository_updates import (
            _source_belongs_to_lineage,
        )

        self.assertTrue(_source_belongs_to_lineage(same, self.lineage))

    def test_inherited_or_other_records_own_nothing(self):
        inherited = CatalogImportSource(
            "literate-ai",
            self.node.project_identity.uri,
            f"git:{self.node.repository_url}@{self.node.resolved_revision}",
            (),
        )
        pins = dict(authority.REVIEWED[_KEY])
        self.assertEqual(
            authority.replacement_owned_paths(
                self.imports(inherited, pins), self.lineage, _CURRENT_URL
            ),
            frozenset(),
        )
        kept = CatalogImportSource(
            "literate-ai", _REVIEWED_IDENTITY, f"git:{_CURRENT_URL}@{'c' * 40}", ()
        )
        other = {path: _sha(content) for path, content in _earlier().items()}
        self.assertEqual(
            authority.replacement_owned_paths(
                self.imports(kept, other), self.lineage, _CURRENT_URL
            ),
            frozenset(),
        )

    def test_unreviewed_provenance_with_the_same_pins_is_not_recognised(self):
        """Codex int11 provenance counter: same pins, but an unrelated
        project, an unrelated origin, or an arbitrary source digest."""
        pins = dict(authority.REVIEWED[_KEY])
        ref = f"git:{_CURRENT_URL}@{'d' * 40}"
        for source in (
            CatalogImportSource("unrelated-project", _REVIEWED_IDENTITY, ref, ()),
            CatalogImportSource(
                "literate-ai",
                _REVIEWED_IDENTITY,
                f"git:https://example.test/unrelated@{'d' * 40}",
                (),
            ),
            CatalogImportSource("literate-ai", "sha256:" + "a" * 64, ref, ()),
            CatalogImportSource(
                "literate-ai", _REVIEWED_IDENTITY, f"git:{_CURRENT_URL}@main", ()
            ),
        ):
            self.assertEqual(
                authority.replacement_owned_paths(
                    self.imports(source, pins), self.lineage, _CURRENT_URL
                ),
                frozenset(),
                source,
            )

    def test_an_earlier_reviewed_revision_stays_recognised(self):
        """Not tied to the running revision: a replacement an earlier
        release applied (another revision of the same origin) is kept."""
        earlier = CatalogImportSource(
            "literate-ai", _REVIEWED_IDENTITY, f"git:{_CURRENT_URL}@{'0' * 40}", ()
        )
        self.assertEqual(
            authority.replacement_owned_paths(
                self.imports(earlier, dict(authority.REVIEWED[_KEY])),
                self.lineage,
                _CURRENT_URL,
            ),
            frozenset(authority.REVIEWED[_KEY]),
        )


if __name__ == "__main__":
    unittest.main()

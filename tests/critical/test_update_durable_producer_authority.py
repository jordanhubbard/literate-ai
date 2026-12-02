"""Codex H9: an ordinary update never infers retirement from a failed proof.

A fresh contained application project (the REAL initializer writes the
starter ``hello-component`` and its lock/audit pair through the normal
producer; both are recorded in the initialization baseline and the template
lacks them) is planned and applied by the ORIGINAL content owner. Each
producer record is a would-be catalog retirement (local == baseline, no
upstream bytes, below a declared Component root), so it exercises the
durable producer authority:

- a STALE negative: the Component's authoring input is edited, so the
  producer's own binding fails; the pair is still an established endpoint
  and is kept exactly (preserved-dynamic, never selected, same node);
- an UNAVAILABLE-proof negative: the producer's binding and, separately, its
  audit store read fail with I/O errors (modelled); the pair is kept;
- a POSITIVE: a genuine unrelated catalog retirement still retires, and the
  pair beside it is kept.

CURRENT-source; DEV; not qualification.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from literate_ai.adapters import project_update_apply as publication
from literate_ai.adapters import project_updates as updates
from literate_ai.contracts import ProjectUpdateClassification

_COMPONENT = "litai/samples/hello-component"
_PAIR = (
    f"{_COMPONENT}/component.lock.json",
    f"{_COMPONENT}/component.resolution-audit.host.json",
)


@unittest.skipUnless(os.name == "posix", "POSIX fixture")
class DurableProducerAuthorityTests(unittest.TestCase):
    def setUp(self):
        from literate_ai.adapters.project_initialization import (
            FilesystemProjectInitializationAdapter,
        )
        from literate_ai.contracts import RepositoryLineage, RepositoryParentSelection
        from tests.support.fixtures_test_repository_initialization_e2e import (
            commit_project,
            origin,
        )

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.origin = origin
        FilesystemProjectInitializationAdapter(
            standard_binding_provider=lambda: None,
            initialization_origin_provider=origin,
            repository_lineage_resolver=lambda selection: RepositoryLineage(
                selection, (), ()
            ),
        ).initialize(
            self.root,
            flavor_selectors=("+python", "+macos"),
            source_intelligence_provider="none",
            empty=False,
            project_type="application",
            parent_selection=RepositoryParentSelection.root(),
        )
        commit_project(self.root)
        for relative in _PAIR:
            self.assertTrue((self.root / relative).is_file(), relative)
        self.held = self._pair_state()

    # -- helpers --------------------------------------------------------
    def _pair_state(self):
        state = {}
        for relative in _PAIR:
            metadata = os.lstat(self.root / relative)
            state[relative] = (
                (self.root / relative).read_bytes(),
                metadata.st_dev,
                metadata.st_ino,
            )
        return state

    def _plan(self):
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        with modeled_origin():
            return updates.FilesystemProjectUpdateAdapter(
                origin_provider=self.origin
            ).plan(self.root)

    def _apply(self, plan):
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        with modeled_origin():
            return publication.apply_project_update(plan, self.root)

    def assert_pair_kept(self, plan, result=None):
        rows = {item.path: item for item in plan.files if item.path in _PAIR}
        self.assertEqual(set(rows), set(_PAIR), sorted(rows))
        for relative, row in rows.items():
            self.assertIs(
                row.classification,
                ProjectUpdateClassification.PRESERVED_DYNAMIC,
                (relative, row.classification),
            )
            self.assertIsNone(row.upstream_identity, relative)
            self.assertEqual(row.local_identity, row.baseline_identity, relative)
        if result is not None:
            for relative in _PAIR:
                self.assertNotIn(relative, result.applied)
        self.assertEqual(self._pair_state(), self.held)

    # -- negatives --------------------------------------------------------
    def test_changed_component_input_keeps_the_pair(self):
        """The Component's authoring input changes, so the producer's own
        binding is STALE: the established endpoints are kept, never retired."""
        from literate_ai.adapters.component_lock_application import (
            ProjectComponentLockSetError,
            current_component_lock_binding,
        )

        manifest = self.root / _COMPONENT / "component.md"
        manifest.write_bytes(
            manifest.read_bytes() + b"\nA local edit to the authoring input.\n"
        )
        with self.assertRaises(ProjectComponentLockSetError):
            current_component_lock_binding(self.root / _COMPONENT)
        for relative in _PAIR:
            self.assertEqual(
                updates._producer_record_authority(self.root / relative),
                "unproven",
                relative,
            )
        plan = self._plan()
        self.assertIs(
            {item.path: item for item in plan.files}[
                f"{_COMPONENT}/component.md"
            ].classification,
            ProjectUpdateClassification.LOCAL_ONLY,
        )
        self.assert_pair_kept(plan)
        result = self._apply(plan)
        self.assert_pair_kept(plan, result)
        self.assertIn(f"{_COMPONENT}/component.md", result.refused["local-only"])

    def test_unavailable_proof_keeps_the_pair(self):
        """The producer's proof is UNAVAILABLE (modelled I/O failures): first
        the lock binding, then only the audit store read. Neither grants
        retirement; the pair is kept and nothing is written to it."""
        from literate_ai.adapters import component_lock_application as application
        from literate_ai.adapters import component_resolution_audits as audits

        def unavailable_binding(component_root):
            raise application.ProjectComponentLockSetError(
                "component_lock.project_lock_set_unavailable",
                "project Component lock set could not be inspected",
            )

        def unreadable_audit(self):
            raise audits.ComponentResolutionAuditStoreError(
                "component_resolution_audit.unavailable",
                "resolution audit could not be read",
            )

        for name, patcher, expected in (
            (
                "binding",
                lambda: mock.patch.object(
                    application,
                    "current_component_lock_binding",
                    side_effect=unavailable_binding,
                ),
                {_PAIR[0]: "unproven", _PAIR[1]: "unproven"},
            ),
            (
                "audit-read",
                lambda: mock.patch.object(
                    audits.ComponentResolutionAuditStore,
                    "read",
                    unreadable_audit,
                ),
                {_PAIR[0]: "current", _PAIR[1]: "unproven"},
            ),
        ):
            with self.subTest(unavailable=name), patcher():
                self.assertEqual(
                    {
                        relative: updates._producer_record_authority(
                            self.root / relative
                        )
                        for relative in _PAIR
                    },
                    expected,
                )
                plan = self._plan()
                self.assert_pair_kept(plan)
                result = self._apply(plan)
                self.assert_pair_kept(plan, result)

    # -- positive ---------------------------------------------------------
    def test_unrelated_catalog_retirement_still_retires(self):
        """A genuine catalog retirement of an untouched, unrelated catalog
        record (not a producer endpoint) is unchanged: it retires; the pair
        beside it is kept."""
        from literate_ai.projects import load_project

        definition = load_project(self.root).definition
        roots = {
            *definition.component_roots,
            *definition.flavor_roots,
            *definition.skill_roots,
            *definition.workflow_roots,
            *definition.routing_roots,
            *definition.mcp_roots,
        }
        plan = self._plan()
        self.assert_pair_kept(plan)
        candidates = sorted(
            item.path
            for item in plan.files
            if item.classification is ProjectUpdateClassification.UNCHANGED
            and item.baseline_identity is not None
            and not item.path.startswith(f"{_COMPONENT}/")
            and any(
                item.path == root or item.path.startswith(root + "/") for root in roots
            )
        )
        self.assertTrue(
            candidates,
            sorted((item.path, item.classification.value) for item in plan.files),
        )
        relative = candidates[0]
        self.assertIsNone(updates._producer_record_authority(self.root / relative))
        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            content.pop(relative, None)
            return content

        with ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(updates, "_upstream_template", upstream)
            )
            stack.enter_context(
                mock.patch.object(publication, "_upstream_template", upstream)
            )
            retiring = self._plan()
            row = next(item for item in retiring.files if item.path == relative)
            self.assertIs(row.classification, ProjectUpdateClassification.UPSTREAM_ONLY)
            self.assert_pair_kept(retiring)
            result = self._apply(retiring)
        self.assertIn(relative, result.applied)
        self.assertFalse(os.path.lexists(self.root / relative))
        self.assert_pair_kept(retiring, result)


if __name__ == "__main__":
    unittest.main()

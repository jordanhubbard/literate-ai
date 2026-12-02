"""Parented (composite) acceptance with a GENUINE Component producer pair.

An end-to-end journey through the candidate's own public APIs only:

1. a REAL local parent: the initializer (root parent selection, empty) plus
   two inheritable skills authored in its framework catalog, committed;
2. a child initialized by the REAL initializer with
   ``RepositoryParentSelection.inherit((file://<parent>@<sha>,))`` through the
   genuine repository-lineage resolver and catalog planner (a local ``file``
   Git transport, no network). The child is not empty, so the same
   initializer writes the starter Component and its genuine lock/audit pair
   through the normal producer;
3. a parent catalog change (one skill changed, one added), committed;
4. the PUBLIC composite update (``litai update --follow-ref <new sha>
   --adopt-added``), planned read-only and then applied.

Asserted: the plan is read-only (child census unchanged); the apply exits 0
with mode ``applied``; the producer lock/audit pair is classified
preserved-dynamic, never applied, and kept with its bytes AND node; every
catalog change is applied (changed bytes equal the parent, added skill
adopted, lineage advanced to the followed revision); the ORIGINAL producer
checker (``prepare_component_lock`` + ``operate_component_lock(check=True)``)
then reports the pair current, or pending exactly as DESIGN §10 / ADR0071
describe (lock current; audit stale only in its catalog inputs), in which
case the public ``litai lock`` renewal makes it current with the lock bytes
untouched.

CURRENT-source; DEV; not qualification.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_TARGET = "host"


def _census(root: Path) -> dict:
    census = {}
    for directory, names, files in os.walk(root, followlinks=False):
        for name in (*names, *files):
            path = Path(directory) / name
            metadata = os.lstat(path)
            content = None
            if os.path.islink(path):
                content = os.readlink(path)
            elif path.is_file():
                content = path.read_bytes()
            census[path.relative_to(root).as_posix()] = (
                metadata.st_mode,
                metadata.st_ino,
                metadata.st_size,
                metadata.st_mtime_ns,
                content,
            )
    return census


@unittest.skipUnless(os.name == "posix", "local file Git transport fixture")
class ParentedCompositeProducerPairTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        environment = patch.dict(
            os.environ,
            {"OBJ_DIR": str(self.base / "objects"), "GIT_ALLOW_PROTOCOL": "file"},
        )
        environment.start()
        self.addCleanup(environment.stop)

    def _modeled(self):
        from literate_ai.adapters import project_layout_framework_resources as res
        from tests.support.fixtures_test_repository_updates import origin

        return patch.object(res, "_read_current_origin", return_value=origin())

    def _initialize(self, target: Path, selection, *, empty: bool):
        from literate_ai.adapters.project_initialization import (
            FilesystemProjectInitializationAdapter,
        )
        from tests.support.fixtures_test_repository_updates import origin

        return FilesystemProjectInitializationAdapter(
            standard_binding_provider=lambda: None,
            initialization_origin_provider=origin,
        ).initialize(
            target,
            flavor_selectors=("+python", "+macos"),
            source_intelligence_provider="none",
            parent_selection=selection,
            empty=empty,
            project_type=None if empty else "application",
        )

    def _invoke(self, *arguments):
        from literate_ai.adapters.project_updates import (
            FilesystemProjectUpdateAdapter,
        )
        from tests.critical.test_update_layout_cli import invoke
        from tests.support.fixtures_test_repository_updates import origin

        with (
            self._modeled(),
            patch(
                "literate_ai.cli.project.FilesystemProjectUpdateAdapter",
                side_effect=lambda **kw: FilesystemProjectUpdateAdapter(
                    origin_provider=origin, **kw
                ),
            ),
        ):
            return invoke(*arguments)

    def _original_check(self, component: Path):
        """(status, report, audit delta) of the ORIGINAL native producer
        checker under the child's own recorded flavor roots."""
        from literate_ai.adapters import component_lock_operations as operations
        from literate_ai.adapters.component_lock_planning import (
            FilesystemComponentLockPlanner,
        )
        from literate_ai.projects import ProjectConfigurationStore
        from tests.critical.test_update_layout_owner_recovery import _audit_delta

        definition = ProjectConfigurationStore(self.child).read().definition
        with self._modeled(), ProjectConfigurationStore.layout_lock(self.child):
            planner = FilesystemComponentLockPlanner()
            roots = tuple(self.child / path for path in definition.flavor_roots)
            prepared = operations.prepare_component_lock(
                component,
                target=_TARGET,
                flavors=(),
                flavor_roots=roots,
                planner=planner,
            )
            report, status = operations.operate_component_lock(
                prepared,
                target=_TARGET,
                flavors=(),
                flavor_roots=roots,
                planner=planner,
                check=True,
                difference=False,
            )
        delta = (
            {}
            if status == 0
            else _audit_delta(
                operations.ComponentResolutionAuditStore(
                    prepared.component_root, _TARGET
                )
                .read()
                .to_dict(),
                prepared.result.catalog_audit.to_dict(),
            )
        )
        return status, report, delta

    def _pair_state(self):
        state = {}
        for relative in self.pair:
            metadata = os.lstat(self.child / relative)
            state[relative] = (
                (self.child / relative).read_bytes(),
                metadata.st_dev,
                metadata.st_ino,
                metadata.st_mode,
            )
        return state

    def test_parented_public_update_keeps_the_genuine_pair_and_applies_catalog(
        self,
    ):
        from literate_ai.adapters.repository_lineage import (
            FilesystemRepositoryLineageStore,
        )
        from literate_ai.contracts import (
            RepositoryParentReference,
            RepositoryParentSelection,
        )
        from literate_ai.projects import load_project
        from tests.support.fixtures_test_repository_initialization_e2e import (
            commit_project,
            git,
        )

        # 1. The REAL local parent and its inheritable catalog.
        parent = self.base / "parent"
        self._initialize(parent, RepositoryParentSelection.root(), empty=True)
        parent_skills = load_project(parent).framework_root / "skills"

        def write_skill(name, text):
            path = parent_skills / name / "SKILL.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                f"---\nname: {name}\ndescription: Parented composite fixture.\n"
                f"---\n\n# {name}\n\n{text}\n",
                encoding="utf-8",
                newline="\n",
            )
            return path

        changed_source = write_skill("parented-change", "Revision A.")
        commit_project(parent)
        revision_a = git(parent, "rev-parse", "HEAD")

        # 2. The child inherits it through the initializer's own route.
        self.child = self.base / "child"
        self._initialize(
            self.child,
            RepositoryParentSelection.inherit(
                (RepositoryParentReference(parent.as_uri(), revision_a),)
            ),
            empty=False,
        )
        child_framework = load_project(self.child).framework_root

        def child_path(source: Path) -> str:
            logical = source.relative_to(parent_skills.parent)
            return (child_framework / logical).relative_to(self.child).as_posix()

        changed = child_path(changed_source)
        self.assertEqual(
            (self.child / changed).read_bytes(), changed_source.read_bytes()
        )
        component = child_framework / "samples" / "hello-component"
        component_relative = component.relative_to(self.child).as_posix()
        self.pair = (
            f"{component_relative}/component.lock.json",
            f"{component_relative}/component.resolution-audit.{_TARGET}.json",
        )
        for relative in self.pair:
            self.assertTrue((self.child / relative).is_file(), relative)
        status, report, delta = self._original_check(component)
        self.assertEqual(
            (status, report["current"]), (0, True), {"report": report, "delta": delta}
        )
        held = self._pair_state()

        # 3. A parent catalog change: one skill changed, one added.
        write_skill("parented-change", "Revision B.")
        added_source = write_skill("parented-added", "Added by B.")
        added = child_path(added_source)
        git(parent, "add", parent_skills.relative_to(parent).as_posix())
        git(parent, "commit", "-m", "Advance the parent catalog to B")
        revision_b = git(parent, "rev-parse", "HEAD")
        self.assertNotEqual(revision_a, revision_b)

        # 4. The public composite update: read-only plan, then apply.
        before = _census(self.child)
        code, value = self._invoke(
            "update", str(self.child), "--follow-ref", revision_b, "--adopt-added"
        )
        self.assertEqual(code, 0, value)
        plan = value["result"]
        self.assertEqual(plan["schema"], "literate-ai/composite-project-update@1")
        self.assertEqual(plan["mode"], "read-only-plan")
        self.assertEqual(_census(self.child), before)
        lineage_rows = {
            row["path"]: row["classification"]
            for row in plan["repository_lineage"]["files"]
        }
        self.assertEqual(lineage_rows.get(changed), "upstream-only", lineage_rows)
        self.assertEqual(lineage_rows.get(added), "upstream-added", lineage_rows)
        framework_rows = {
            row["path"]: row["classification"] for row in plan["framework"]["files"]
        }
        for relative in self.pair:
            self.assertEqual(
                framework_rows.get(relative), "preserved-dynamic", relative
            )

        code, value = self._invoke(
            "update",
            str(self.child),
            "--follow-ref",
            revision_b,
            "--adopt-added",
            "--apply",
        )
        self.assertEqual(code, 0, value)
        applied = value["result"]
        self.assertEqual(applied["mode"], "applied", applied)
        self.assertEqual(
            applied["repository_lineage"]["files"],
            plan["repository_lineage"]["files"],
        )
        framework_rows = {
            row["path"]: row["classification"] for row in applied["framework"]["files"]
        }
        for relative in self.pair:
            self.assertEqual(
                framework_rows.get(relative), "preserved-dynamic", relative
            )
            for written in ("applied", "adopted", "merged"):
                self.assertNotIn(relative, applied["framework"]["applied"][written])
        # The producer pair is kept: bytes, device/inode and mode.
        self.assertEqual(self._pair_state(), held)
        # Every catalog change is applied.
        self.assertEqual(
            (self.child / changed).read_bytes(), changed_source.read_bytes()
        )
        self.assertEqual((self.child / added).read_bytes(), added_source.read_bytes())
        self.assertEqual(
            FilesystemRepositoryLineageStore(self.child)
            .load()[0]
            .parents[0]
            .requested_revision,
            revision_b,
        )

        # The ORIGINAL checker: current, or pending exactly as the contract
        # says, then the public renewal.
        status, report, delta = self._original_check(component)
        detail = {"report": report, "audit_delta": delta}
        if status == 0:
            self.assertIs(report["current"], True, detail)
            print("producer pair after update: current", file=sys.stderr)
            return
        print(f"producer pair after update: pending {sorted(delta)}", file=sys.stderr)
        self.assertEqual(status, 1, detail)
        self.assertIs(report["current"], False, detail)
        self.assertEqual(report["lock"]["state"], "current", detail)
        self.assertEqual(report["catalog_audit"]["state"], "stale", detail)
        self.assertTrue(delta, detail)
        self.assertLessEqual(set(delta), {"catalog_identity", "candidates"}, detail)
        lock_bytes = (self.child / self.pair[0]).read_bytes()
        code, value = self._invoke("lock", str(component), "--target", _TARGET)
        self.assertEqual(code, 0, value)
        status, report, delta = self._original_check(component)
        self.assertEqual(
            (status, report["current"]), (0, True), {"report": report, "delta": delta}
        )
        self.assertEqual((self.child / self.pair[0]).read_bytes(), lock_bytes)


if __name__ == "__main__":
    unittest.main()

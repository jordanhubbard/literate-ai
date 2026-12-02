"""§7.3 historical compatibility: later contained updates below Q.

Additions, rollbacks and catalog retirement.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from tests.critical.test_layout_historical_recovery import (
    _census,
    _nodes,
    _ProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class LaterContainedAdditionTests(_ProtectedRootFixture):
    """Item 4 (focused): a LATER public ``update --apply --adopt-added`` on
    the contained protecting root ADDS an upstream file directly below the
    child-checked Q directory ``litai``. The ORIGINAL contained owner's
    targets are admitted only through the host members record written
    before its first write (``contained_update_guard``); exit 0, Q intact,
    the name witnessed; a FOREIGN name in the same directory still refuses;
    the following update is a clean no-op. The journaled branch on the
    protecting root refuses outside the composer's scope, and inside it a Q
    tamper refuses the effect."""

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_adopted_addition_below_q_is_witnessed_and_applies(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters import project_update_apply as publication
        from literate_ai.adapters import project_updates as updates
        from literate_ai.cli import project
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        self.first_v()
        relative = "litai/ADDED-GUIDE.md"
        added = b"# Added upstream guide\n"
        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            content[relative] = added
            return content

        with (
            modeled_origin(),
            mock.patch.object(updates, "_upstream_template", side_effect=upstream),
            mock.patch.object(publication, "_upstream_template", side_effect=upstream),
            mock.patch.object(
                project,
                "FilesystemProjectUpdateAdapter",
                side_effect=lambda: updates.FilesystemProjectUpdateAdapter(
                    origin_provider=origin
                ),
            ),
        ):
            status, out, err = self.invoke("--apply", "--adopt-added")
            self.assertEqual(status, 0, out + err)
            result = json.loads(out)["result"]
            self.assertEqual(result["mode"], "applied", result)
            self.assertIn(relative, result["application"]["adopted"], result)
            self.assertEqual((self.root / relative).read_bytes(), added)
            self.assertEqual(_census(self.journal), self.retained)
            self.assertEqual(
                _census(self.root / "litai/.literate/framework-placement-x"),
                self.placement,
            )
            retention = hp.load_retention(self.root, self.coordination)
            self.assertIn("ADDED-GUIDE.md", hp.admitted_v_names(retention)["litai"])
            # Admitted ONLY through the original owner's PUBLISHED record.
            self.assertEqual(
                [(state, record["added"]) for state, record in self._contained()],
                [("published", {"litai": ["ADDED-GUIDE.md"]})],
            )
            hp.revalidate(retention)
            status, out, err = self.invoke()
            self.assertEqual(status, 0, out + err)
        state, plan, result = self.update()
        self.assertEqual(state.state, composer.CONTAINED, state)
        self.assertEqual((plan["blockers"], plan["steps"], result), ([], [], None))
        # A name no owner record witnesses is still foreign.
        (self.root / "litai" / "FOREIGN.md").write_text("foreign\n")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hp.revalidate(hp.load_retention(self.root, self.coordination))
        self.assertEqual(
            raised.exception.code, "project.layout.retained_member_changed"
        )

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_journaled_branch_requires_scope_and_refuses_q_tamper(self):
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters.project_layout_historical_scope import protecting

        self.first_v()
        target = self.root / "litai/SKILL.md"
        before = target.read_bytes()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hp.journaled_update_guard(self.root)
        self.assertEqual(
            raised.exception.code, "project.layout.retained_target_conflict"
        )
        retention = hp.load_retention(self.root, self.coordination)
        with protecting(retention):
            hp.journaled_update_guard(self.root)  # in scope: admitted
            hp.scoped_effect(self.root, [target], ())
            member = self.root / "litai/.literate/framework-placement-x/intent.json"
            member.write_text('{"tampered": true}\n')
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                hp.scoped_effect(self.root, [target], ())
            self.assertEqual(
                raised.exception.code, "project.layout.retained_member_changed"
            )
        self.assertEqual(target.read_bytes(), before)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_journaled_apply_outside_scope_refuses_before_the_journal(self):
        from unittest import mock

        from literate_ai.adapters import project_update_apply as publication

        self.first_v()
        guard = mock.Mock(
            side_effect=ProjectLayoutPlanError(
                "retained_target_conflict", "outside scope"
            )
        )
        with (
            mock.patch(
                "literate_ai.adapters.project_layout_historical_retention"
                ".journaled_update_guard",
                guard,
            ),
            mock.patch.object(publication, "_apply_journaled") as journaled,
        ):
            plan = self._fresh_plan()
            with self.assertRaises(ProjectLayoutPlanError):
                publication.apply_project_update(plan, self.root, _journal=object())
        guard.assert_called_once()
        journaled.assert_not_called()

    # -- Finding 1: admission is bound to the owner's publication facts ----

    def _contained(self):
        """(state, intent) of every contained update C on this protection."""
        from literate_ai.adapters import project_layout_historical_retention as hp

        retention = hp.load_retention(self.root, self.coordination)
        rows = []
        for directory, protects in hp._v_directories(retention):
            if hp.hr._exists_in(directory, hp.CONTAINED_INTENT):
                rows.append(
                    (
                        hp.contained_update_state(retention, protects["V"]),
                        hp.hr.read_anchor(directory, hp.CONTAINED_INTENT),
                    )
                )
        return rows

    def _upstream(self, change):
        """The fixture's upstream template with ``change(content)`` applied,
        for the planner, the owner and the public CLI."""
        from contextlib import ExitStack
        from unittest import mock

        from literate_ai.adapters import project_update_apply as publication
        from literate_ai.adapters import project_updates as updates
        from literate_ai.cli import project
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            change(content)
            return content

        stack = ExitStack()
        stack.enter_context(modeled_origin())
        for module in (updates, publication):
            stack.enter_context(
                mock.patch.object(module, "_upstream_template", side_effect=upstream)
            )
        stack.enter_context(
            mock.patch.object(
                project,
                "FilesystemProjectUpdateAdapter",
                side_effect=lambda: updates.FilesystemProjectUpdateAdapter(
                    origin_provider=origin
                ),
            )
        )
        return stack

    def _plan(self):
        from literate_ai.adapters import project_updates as updates
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        return updates.FilesystemProjectUpdateAdapter(origin_provider=origin).plan(
            self.root
        )

    def _foreign_same_name_refuses(self, relative):
        from literate_ai.adapters import project_layout_historical_retention as hp

        retention = hp.load_retention(self.root, self.coordination)
        parent, _, name = relative.rpartition("/")
        self.assertNotIn(name, hp.admitted_v_names(retention).get(parent, []))
        hp.revalidate(retention)  # nothing foreign yet
        (self.root / relative).write_text("foreign\n")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hp.revalidate(hp.load_retention(self.root, self.coordination))
        self.assertEqual(
            raised.exception.code, "project.layout.retained_member_changed"
        )

    def _failed_addition(self, **apply):
        from literate_ai.adapters import project_update_apply as publication

        self.first_v()
        relative = "litai/ADDED-GUIDE.md"

        def members():
            # Paths and bytes (the owner's checkpoint rollback rewrites its
            # checkpoint through a fresh node; that is the owner's contract).
            return {
                path: value[2] for path, value in _nodes(self.root / "litai").items()
            }

        litai = members()

        def add(content):
            content[relative] = b"# Added upstream guide\n"

        with self._upstream(add):
            plan = self._plan()
            with self.assertRaises(Exception) as raised:
                publication.apply_project_update(
                    plan, self.root, adopt_added=True, **apply
                )
        self.assertFalse(os.path.lexists(self.root / relative))
        self.assertEqual(members(), litai)
        self.assertEqual(_census(self.journal), self.retained)
        # The intent named the planned addition, but no publication fact
        # exists: the name is NOT admitted.
        rows = self._contained()
        self.assertEqual(len(rows), 1, rows)
        state, intent = rows[0]
        self.assertEqual(intent["added"], {"litai": ["ADDED-GUIDE.md"]})
        self.assertNotEqual(state, "published")
        self._foreign_same_name_refuses(relative)
        return state, raised.exception

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_before_the_first_write_admits_nothing(self):
        from unittest import mock

        from literate_ai.adapters import project_update_apply as publication

        real, calls = publication._write_exact, []

        def failing(target, content, **kwargs):
            calls.append(Path(target).name)
            if len(calls) == 1:
                raise OSError("injected before the first byte")
            return real(target, content, **kwargs)

        with mock.patch.object(publication, "_write_exact", failing):
            state, error = self._failed_addition()
        self.assertEqual(calls[0], "ADDED-GUIDE.md", calls)
        self.assertIsInstance(error, OSError)
        self.assertEqual(state, "rolled-back")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_rolled_back_addition_admits_nothing(self):
        def validator(root):
            self.assertTrue((Path(root) / "litai/ADDED-GUIDE.md").is_file())
            raise ValueError("injected after the owner's writes")

        state, error = self._failed_addition(validator=validator)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(state, "rolled-back")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failed_host_publication_rolls_back_and_admits_nothing(self):
        """The validator passed, then the host PUBLISHED record write fails
        (an ordinary anchor write/fsync failure): the owner's rollback
        contract undoes the writes and the checkpoint, C records its
        rolled-back terminal, and the planned name is never admitted."""
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_retention as hp

        real, attempts, validated = hp.hr._write_exclusive, [], []

        def failing(directory, name, value):
            if name == hp.CONTAINED_PUBLISHED:
                attempts.append(name)
                raise OSError("injected host publication failure")
            return real(directory, name, value)

        def validator(root):
            validated.append(True)

        with mock.patch.object(hp.hr, "_write_exclusive", failing):
            state, error = self._failed_addition(validator=validator)
        self.assertEqual((validated, attempts), ([True], [hp.CONTAINED_PUBLISHED]))
        self.assertIsInstance(error, OSError)
        self.assertEqual(state, "rolled-back")

    def _failed_after_publication_create(self, failing_call):
        """The validator passed and C's published record was CREATED, then
        ``failing_call`` (patched on ``hr``) fails inside that same record
        write: the owner withdraws exactly its own publication by a
        superseding rolled-back terminal, restores every file and the
        checkpoint, and the planned name is never admitted."""
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_retention as hp

        armed, failed = [], []
        target, real = failing_call
        original = getattr(target, real)

        def failing(*args, **kwargs):
            if armed and not failed:
                failed.append(real)
                raise OSError(f"injected {real} failure after the create")
            return original(*args, **kwargs)

        def validator(root):
            armed.append(True)

        with mock.patch.object(target, real, failing):
            state, error = self._failed_addition(validator=validator)
        self.assertEqual(failed, [real])
        self.assertIsInstance(error, OSError)
        self.assertEqual(state, "rolled-back")
        retention = hp.load_retention(self.root, self.coordination)
        (directory,) = [
            directory
            for directory, _protects in hp._v_directories(retention)
            if hp.hr._exists_in(directory, hp.CONTAINED_INTENT)
        ]
        # The created record still exists; its owner's terminal supersedes it.
        self.assertTrue(hp.hr._exists_in(directory, hp.CONTAINED_PUBLISHED))
        terminal = hp.hr.read_anchor(directory, hp.CONTAINED_ROLLED_BACK)
        node = os.lstat(directory / hp.CONTAINED_PUBLISHED)
        self.assertEqual(terminal["supersedes"]["node"], [node.st_dev, node.st_ino])
        return directory

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failed_publication_flush_after_create_withdraws_it(self):
        from literate_ai.adapters import project_layout_historical_recovery as hr

        self._failed_after_publication_create((hr, "_sync_directory"))

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failed_publication_leaf_flush_withdraws_it(self):
        from literate_ai.adapters import project_layout_historical_recovery as hr

        self._failed_after_publication_create((hr.os, "fsync"))

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_foreign_record_at_a_withdrawn_publication_refuses(self):
        """After the withdrawal, a FOREIGN file at the published record's
        name (here: the same bytes on a new node) is refused typed; it never
        becomes an authoritative publication."""
        from literate_ai.adapters import project_layout_historical_recovery as hr
        from literate_ai.adapters import project_layout_historical_retention as hp

        directory = self._failed_after_publication_create((hr, "_sync_directory"))
        identity = retention_identity(directory)
        published = directory / hp.CONTAINED_PUBLISHED
        payload = published.read_bytes()
        before = os.lstat(published)
        # The foreign replacement is created WHILE the original still exists
        # (no inode reuse), proved distinct, then renamed over it.
        foreign = published.with_name(published.name + ".foreign")
        descriptor = os.open(foreign, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)
        replacement = os.lstat(foreign)
        self.assertNotEqual(
            (replacement.st_dev, replacement.st_ino), (before.st_dev, before.st_ino)
        )
        os.replace(foreign, published)
        self.assertEqual(os.lstat(published).st_ino, replacement.st_ino)
        self.assertEqual(published.read_bytes(), payload)

        def load():
            return hp.load_retention(self.root, self.coordination)

        for check in (
            lambda: hp.admitted_v_names(load()),
            lambda: hp.contained_update_state(load(), identity),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                check()
            self.assertEqual(raised.exception.code, "project.layout.anchor_invalid")
        # The foreign file is preserved exactly (never deleted or replaced).
        self.assertEqual(os.lstat(published).st_ino, replacement.st_ino)
        self.assertEqual(published.read_bytes(), payload)

    # -- Finding 4: a supported catalog retirement below the retained Q ----

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_catalog_retirement_below_q_is_witnessed_and_applies(self):
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.contracts import ProjectUpdateClassification
        from literate_ai.projects import load_project

        self.first_v()
        definition = load_project(self.root).definition
        roots = {
            *definition.component_roots,
            *definition.flavor_roots,
            *definition.skill_roots,
            *definition.workflow_roots,
            *definition.routing_roots,
            *definition.mcp_roots,
        }
        with self._upstream(lambda content: None):
            plan = self._plan()
        candidates = sorted(
            item.path
            for item in plan.files
            if item.classification is ProjectUpdateClassification.UNCHANGED
            and item.baseline_identity is not None
            and item.path.startswith("litai/")
            and any(
                item.path == root or item.path.startswith(root + "/") for root in roots
            )
        )
        self.assertTrue(
            candidates,
            (
                sorted(roots),
                sorted((item.path, item.classification.value) for item in plan.files),
            ),
        )
        relative = candidates[0]
        before = _nodes(self.root / "litai")
        with self._upstream(lambda content: content.pop(relative, None)):
            retiring = self._plan()
            row = next(item for item in retiring.files if item.path == relative)
            self.assertIs(row.classification, ProjectUpdateClassification.UPSTREAM_ONLY)
            status, out, err = self.invoke("--apply")
            self.assertEqual(status, 0, out + err)
            result = json.loads(out)["result"]
            self.assertEqual(result["mode"], "applied", result)
            self.assertIn(relative, result["application"]["applied"], result)
            self.assertFalse(os.path.lexists(self.root / relative))
            # Only the retired file left litai; Q is intact.
            self.assertEqual(
                set(before) - set(_nodes(self.root / "litai")),
                {relative.removeprefix("litai/")},
            )
            self.assertEqual(_census(self.journal), self.retained)
            self.assertEqual(
                _census(self.root / "litai/.literate/framework-placement-x"),
                self.placement,
            )
            hp.revalidate(hp.load_retention(self.root, self.coordination))
            # Witnessed through the ORIGINAL owner's own records.
            rows = self._contained()
            self.assertEqual(
                [(state, record["retired"]) for state, record in rows],
                [("published", [relative])],
                rows,
            )
            status, out, err = self.invoke()
            self.assertEqual(status, 0, out + err)
        parent = relative.rpartition("/")[0]
        if parent in hp.q_directories(hp.load_retention(self.root, self.coordination)):
            self._foreign_same_name_refuses(relative)
        state, plan, result = self.update()
        self.assertEqual(state.state, composer.CONTAINED, state)
        self.assertEqual((plan["blockers"], plan["steps"], result), ([], [], None))

    def _fresh_plan(self):
        from literate_ai.adapters import project_updates as updates
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        with modeled_origin():
            return updates.FilesystemProjectUpdateAdapter(origin_provider=origin).plan(
                self.root
            )


if __name__ == "__main__":
    unittest.main()


def retention_identity(directory):
    """C's identity, from its own intent record (``C``)."""
    from literate_ai.adapters import project_layout_historical_retention as hp

    return hp.hr.read_anchor(directory, hp.CONTAINED_INTENT)["C"]

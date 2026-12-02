"""§7.3 historical compatibility: the protected V end to end and a later applied V.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import json
import os
import unittest

from tests.critical.test_layout_historical_recovery import (
    _census,
    _ProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class EndToEndProtectedUpdateTests(_ProtectedRootFixture):
    __doc__ = _ProtectedRootFixture.__doc__

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_metadata_only_v_compensates_member_wise(self):
        """A metadata-only V places member-wise (A5) and commits nothing: the
        composer's containment audit refuses (the successors never ran), and
        the metadata compensation is the A5 member-wise inverse. Clean
        compensation: the legacy root is back, Q untouched, U still protects."""
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters import project_layout_update as composer

        manifest = self.root / "literate.project.json"
        before = manifest.read_bytes()
        _state, plan, result = self.update(steps=(composer.MetadataStep(),))
        self.assertIsNotNone(result, plan)
        metadata = next(row for row in plan["steps"] if row["owner"] == "metadata")
        rows = result.get("compensation", [])
        if rows != [{"owner": "metadata", "status": "compensated"}]:
            # Surface the owner's own typed message (the result carries only
            # its code): re-enter the same recovery entry point.
            migration.recover_legacy_layout_migration(
                self.root, metadata["plan_identity"], acknowledge=True
            )
        self.assertEqual(
            (result["status"], result["exit_status"]), ("compensated", 1), result
        )
        self.assertEqual(
            result["error"]["code"], "project.layout.containment_incomplete"
        )
        self.assertEqual(manifest.read_bytes(), before)
        self.assertFalse((self.root / "litai/literate.project.json").exists())
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(
            _census(self.root / "litai/.literate/framework-placement-x"), self.placement
        )
        live = hp.v_journal_coordinate(
            hp.load_retention(self.root, self.coordination), metadata["plan_identity"]
        )
        self.assertFalse(os.path.lexists(live))
        hp.revalidate(hp.load_retention(self.root, self.coordination))

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_protected_v_is_clean(self):
        self.first_v()

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_a_later_v_stays_clean(self):
        from literate_ai.adapters import project_layout_update as composer

        self.first_v()
        # A LATER V on the committed, up-to-date protecting root: a CLEAN
        # no-op (contained, no blocker, no step, nothing to apply), never a
        # refusal (a refusal is BLOCKED/RECOVERY_REQUIRED or carries
        # blockers) and never a pending migration or a foreign child.
        state, plan, result = self.update()
        self.assertIn(state.state, {composer.CONTAINED, composer.NATIVE}, state)
        self.assertIn("historical_protects", plan)
        self.assertEqual(
            (plan["blockers"], plan["steps"], plan["applicable"]), ([], [], False), plan
        )
        self.assertIsNone(result)
        self.assertEqual(_census(self.journal), self.retained)


class LaterAppliedVTests(_ProtectedRootFixture):
    """Item 3 (focused, replaces the hand-written ``errors.log`` fixture,
    which had no owner facts): a SECOND APPLIED commit on the contained
    protecting root through the ORIGINAL public issuer. After the first V
    committed, the upstream template of a V-placed framework file changes
    (the fixture's upstream text, exactly as the contained root update
    tests model it); the PUBLIC ``litai update --apply`` routes to the
    contained root owner (three-way template update) and APPLIES it with
    exit 0, Q intact and the first V's members admitted only through its
    witnessed members record; the FOLLOWING update is a clean no-op."""

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_later_template_change_commits_through_the_public_update(self):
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
        retention = hp.load_retention(self.root, self.coordination)
        first = hp.admitted_v_names(retention)
        relative = "litai/SKILL.md"
        target = self.root / relative
        self.assertIn("SKILL.md", first.get("litai", []), first)
        before = target.read_bytes()
        after = before + b"\nLater upstream guidance.\n"
        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            content[relative] = after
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
            # The contained protecting root is CONTAINED: the layout stage is
            # a clean no-op and the public update reaches the contained owner.
            self.assertEqual(
                composer.detect_layout_state(self.root).state, composer.CONTAINED
            )
            status, out, err = self.invoke("--apply")
            self.assertEqual(status, 0, out + err)
            result = json.loads(out)["result"]
            self.assertEqual(result["mode"], "applied", result)
            self.assertIn(relative, result["application"]["applied"], result)
            self.assertEqual(target.read_bytes(), after)
            self.assertEqual(_census(self.journal), self.retained)
            self.assertEqual(
                _census(self.root / "litai/.literate/framework-placement-x"),
                self.placement,
            )
            hp.revalidate(hp.load_retention(self.root, self.coordination))
            # The FOLLOWING update: nothing upstream moved, nothing applied.
            status, out, err = self.invoke()
            self.assertEqual(status, 0, out + err)
            again = json.loads(out)["result"]
            self.assertEqual(again["mode"], "read-only-plan", again)
            rows = {row["path"]: row for row in again["framework"]["files"]}
            self.assertIn(
                rows.get(relative, {}).get("classification", "unchanged"),
                {"unchanged", "already-current"},
                rows.get(relative),
            )
            self.assertFalse(
                [
                    path
                    for path, row in rows.items()
                    if row.get("classification")
                    not in ("unchanged", "already-current", "preserved-dynamic")
                ],
                rows,
            )
        later = hp.admitted_v_names(hp.load_retention(self.root, self.coordination))
        for directory, names in first.items():
            self.assertLessEqual(set(names), set(later.get(directory, ())))
        state, plan, result = self.update()
        self.assertEqual(state.state, composer.CONTAINED, state)
        self.assertEqual((plan["blockers"], plan["steps"], result), ([], [], None))


if __name__ == "__main__":
    unittest.main()

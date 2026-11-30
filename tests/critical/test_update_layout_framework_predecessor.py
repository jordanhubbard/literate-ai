"""S6: the framework owner after (and planned against) the metadata owner.

PROJECT-LAYOUT-001. Fixture: CURRENT-source ``LEGACY_ROOT_FIXTURE`` real
owner round-trips, NOT the published 1.3.1 fixtures
(``tests.support.legacy_131_projects``); no wheel provenance is rewritten.
The current-source fixture is initialized by a fixed placeholder test origin
(``https://example.test/literate-ai.git``). The framework resource owner
compares the initializing origin with the RUNNING initializer's origin
(``_read_current_origin``) and refuses a different distribution. The
framework suites model exactly that boundary; these journeys do the same,
and the unmodeled boundary still refuses (the product check is unchanged).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_framework_resources as resources
from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_framework_ingress import (
    close_observed_framework_selection,
    read_existing_framework_authority,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import (
    initialize_root,
    origin,
)

_REFERENCE = "docs/user/project-layout.md"


@contextmanager
def modeled_origin():
    """The fixture's initializing origin is the running initializer's origin."""
    with patch.object(resources, "_read_current_origin", return_value=origin()):
        yield


def _git(root, *arguments):
    subprocess.run(
        ["git", "-C", str(root), *arguments], check=True, capture_output=True
    )


def commit(root):
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(
        root,
        "-c",
        "user.name=Layout Fixture",
        "-c",
        "user.email=layout@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "legacy fixture",
    )


class LegacyFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        initialize_root(cls.template, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.template, self.root)

    def code(self, call):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            call()
        return raised.exception.code

    def apply_metadata(self):
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        _value, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        return plan

    def read_native(self):
        public, selection = read_existing_framework_authority(self.root)
        self.addCleanup(close_observed_framework_selection, selection)
        return public, selection


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FixtureOriginBoundaryTests(LegacyFixture):
    """Finding F2: the fixture origin is modeled, never the product check."""

    def check(self):
        self.apply_metadata()
        self.assertEqual(
            self.code(self.read_native),
            "project.layout.framework_resource_unavailable",
        )
        with modeled_origin():
            public, _selection = self.read_native()
        self.assertEqual(public["framework_directory"], "litai")
        self.assertTrue(public["placements"] and public["owned_placements"])
        return public

    def test_framework_owner_reads_the_applied_metadata_without_git(self):
        public = self.check()
        # TEMPORARY INVENTORY FINDING, not acceptance: without Git the
        # metadata owner's journal stays at the transient root coordinate
        # until the envelope archives it, and the framework owner's source
        # scope reports its reference-bearing records as owners required.
        # Nothing else blocks. Codex: exclude ONLY the actual owner's current,
        # canonically validated journal bound to an active envelope; then this
        # case becomes a genuine applicable no-Git planning case.
        self.assertFalse(public["applicable"])
        self.assertTrue(public["required_owners"])
        self.assertTrue(
            all(
                row["path"].startswith(".literate-layout-migration/journal/")
                for row in public["required_owners"]
            )
        )

    def test_framework_owner_reads_the_applied_metadata_in_git(self):
        commit(self.root)
        public = self.check()
        self.assertTrue(public["applicable"])
        self.assertEqual(public["required_owners"], [])


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class MetadataCoordinationAdmissionTests(LegacyFixture):
    """The no-Git root journal residue, by the F1(a) ownership principle.

    The active envelope is published after the metadata apply here (the
    container is the owner's own creation); it names the metadata step with
    the applied plan identity, as the composer's envelope does.
    """

    def applied(self, *, envelope=True, identity=None):
        from literate_ai.adapters.project_layout_migration import (
            layout_coordination,
        )
        from literate_ai.adapters.project_layout_update_envelope import (
            publish_envelope,
        )

        plan = self.apply_metadata()
        self.identity = plan["plan_identity"]
        self.coordination = layout_coordination(self.root)
        if envelope:
            publish_envelope(
                self.coordination,
                {
                    "project": str(self.root),
                    "update_plan_identity": "sha256:" + "0" * 64,
                    "steps": [
                        {
                            "owner": "metadata",
                            "plan_identity": identity or self.identity,
                        }
                    ],
                },
            )
        return plan

    def read(self):
        with modeled_origin():
            public, selection = read_existing_framework_authority(
                self.root, metadata_journal=self.identity
            )
        self.addCleanup(close_observed_framework_selection, selection)
        return public

    def test_admitted_owner_journal_leaves_no_git_planning_applicable(self):
        self.applied()
        public = self.read()
        self.assertTrue(public["applicable"])
        self.assertEqual(public["required_owners"], [])
        # Without the composite context nothing is skipped (never by name).
        with modeled_origin():
            plain, _selection = self.read_native()
        self.assertFalse(plain["applicable"])

    def test_git_toplevel_journal_is_outside_the_root(self):
        commit(self.root)
        plan = self.apply_metadata()
        self.identity = plan["plan_identity"]
        public = self.read()
        self.assertTrue(public["applicable"])

    def test_unknown_container_entry_still_blocks(self):
        self.applied()
        container = self.coordination.container
        shutil.copyfile(container / "journal" / "intent.json", container / "x.json")
        public = self.read()
        self.assertFalse(public["applicable"])
        self.assertEqual(
            [row["path"] for row in public["required_owners"]],
            [".literate-layout-migration/x.json"],
        )

    def test_foreign_container_refuses(self):
        self.applied()
        os.chmod(self.coordination.container, 0o755)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")

    def substitute(self, directory):
        """Replace ``directory`` by an intact copy; keep the original aside."""
        original = directory.with_name(directory.name + "-original")
        aside = self.root.parent / "aside"
        shutil.copytree(directory, original, symlinks=True)
        os.rename(directory, aside / directory.name if aside.is_dir() else aside)
        os.rename(original, directory)
        return aside

    def test_copied_container_refuses_and_original_is_untouched(self):
        self.applied()
        container = self.coordination.container
        before = container.lstat().st_ino
        aside = self.substitute(container)
        self.assertNotEqual(container.lstat().st_ino, before)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")
        self.assertEqual(aside.lstat().st_ino, before)
        self.assertTrue((aside / "journal" / "intent.json").is_file())

    def test_copied_journal_refuses(self):
        self.applied()
        journal = self.coordination.journal
        before = journal.lstat().st_ino
        aside = self.substitute(journal)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")
        self.assertEqual(aside.lstat().st_ino, before)

    def test_copied_envelope_refuses(self):
        from literate_ai.adapters.project_layout_update_envelope import (
            envelope_path,
        )

        self.applied()
        self.substitute(envelope_path(self.coordination))
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")

    def test_envelope_must_be_active_and_name_this_step(self):
        self.applied(identity="sha256:" + "1" * 64)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")

    def test_missing_envelope_refuses(self):
        self.applied(envelope=False)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FrameworkPredecessorModeTests(LegacyFixture):
    """The framework owner planned against the issued metadata predecessor.

    Real owner round-trips on the CURRENT-source ``LEGACY_ROOT_FIXTURE``
    (Git and no-Git); not the published 1.3.1 journeys.
    """

    def prospective(self):
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )

        value, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        return value, plan, observe_project_layout(self.root, predecessor=value)

    def test_observation_carries_its_issued_predecessor(self):
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
            require_observation_predecessor,
        )

        value, _plan, observation = self.prospective()
        self.assertIs(observation.predecessor, value)
        self.assertIs(require_observation_predecessor(observation), value)
        # A native observation carries none.
        other = Path(self.root.parent / "native")
        shutil.copytree(self.root, other)
        _second, plan = predecessor.metadata_predecessor(other, (_REFERENCE,))
        self.apply_metadata_at(other, plan)
        self.assertIsNone(observe_project_layout(other).predecessor)

    def apply_metadata_at(self, root, plan):
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        apply_legacy_layout_migration(
            root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )

    def test_foreign_snapshot_or_context_pairing_refuses(self):
        import dataclasses

        from literate_ai.adapters.project_layout_planning import (
            require_observation_predecessor,
        )

        value, _plan, observation = self.prospective()
        for field, replacement in (
            ("snapshot", dataclasses.replace(value.snapshot)),
            ("context", dataclasses.replace(value.context)),
        ):
            with self.subTest(field=field):
                forged = dataclasses.replace(observation, **{field: replacement})
                self.assertEqual(
                    self.code(lambda f=forged: require_observation_predecessor(f)),
                    "project.layout.predecessor_invalid",
                )
                with modeled_origin():
                    self.assertEqual(
                        self.code(
                            lambda f=forged: (
                                resources.observe_original_framework_resources(f)
                            )
                        ),
                        "project.layout.predecessor_invalid",
                    )

    def resource_roundtrip(self):
        """Prospective resources equal live resources after the real apply."""
        value, plan, observation = self.prospective()
        with modeled_origin():
            planned = resources.observe_original_framework_resources(observation)
        self.assertIs(planned.snapshot, value.snapshot)
        self.apply_metadata_at(self.root, plan)
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )

        with modeled_origin():
            live = resources.observe_original_framework_resources(
                observe_project_layout(self.root)
            )
        self.assertEqual(planned.identity, live.identity)
        self.assertEqual(dict(planned.files), dict(live.files))
        self.assertEqual(dict(planned.roles), dict(live.roles))
        # The applied tree no longer matches the predecessor: the planned
        # resources refuse at their next currentness boundary.
        with modeled_origin():
            self.assertIn(
                self.code(
                    lambda: resources.require_current_framework_resources(planned)
                ),
                {
                    # the metadata owner's own input check: now contained
                    "project.layout.migration_profile",
                    "project.layout.target_occupied",
                },
            )

    def test_resources_in_predecessor_mode_without_git(self):
        self.resource_roundtrip()

    def test_resources_in_predecessor_mode_in_git(self):
        commit(self.root)
        self.resource_roundtrip()

    def test_resources_refuse_a_changed_predecessor_source(self):
        _value, _plan, observation = self.prospective()
        with modeled_origin():
            planned = resources.observe_original_framework_resources(observation)
            path = self.root / ".literate" / "initialization-origin.json"
            path.write_bytes(path.read_bytes() + b" ")
            self.assertIn(
                self.code(
                    lambda: resources.require_current_framework_resources(planned)
                ),
                {"project.layout.plan_stale", "project.layout.capture_changed"},
            )


_ACTIONS = (
    "placements",
    "owned_placements",
    "resident_edits",
    "delegate_edits",
    "reference_edits",
    "owned_creations",
)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FrameworkPlanAgainstPredecessorTests(LegacyFixture):
    """The framework owner's REAL selection planned against P_meta.

    CURRENT-source ``LEGACY_ROOT_FIXTURE`` real owner round-trips (Git and
    no-Git); the published 1.3.1 journeys are separate and still required.
    """

    def plan(self):
        from literate_ai.adapters.project_layout_framework_ingress import (
            observe_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )
        from tests.critical.test_update_layout_composer import census

        value, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        before = census(self.root)
        with modeled_origin():
            public, selection = observe_existing_framework_authority(
                observe_project_layout(self.root, predecessor=value)
            )
        self.addCleanup(close_observed_framework_selection, selection)
        self.assertEqual(census(self.root), before)  # planning wrote nothing
        return value, plan, public, selection

    def applied_native(self, plan, *, git):
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )
        from literate_ai.adapters.project_layout_update_envelope import (
            publish_envelope,
        )

        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        coordination = layout_coordination(self.root)
        options = {}
        if not git:
            publish_envelope(
                coordination,
                {
                    "project": str(self.root),
                    "update_plan_identity": "sha256:" + "0" * 64,
                    "steps": [
                        {"owner": "metadata", "plan_identity": plan["plan_identity"]}
                    ],
                },
            )
            options["metadata_journal"] = plan["plan_identity"]
        with modeled_origin():
            public, selection = read_existing_framework_authority(self.root, **options)
        self.addCleanup(close_observed_framework_selection, selection)
        journal, intent = _load_journal(coordination, plan["plan_identity"])
        return public, selection, journal, intent

    def test_prospective_selection_never_applies(self):
        from literate_ai.adapters.project_layout_framework_transaction import (
            _entries,
            apply_framework_authority,
        )

        _value, _plan, public, selection = self.plan()
        self.assertTrue(public["applicable"])
        self.assertEqual(
            self.code(
                lambda: apply_framework_authority(selection, public["plan_identity"])
            ),
            "project.layout.prospective_apply",
        )
        # The decoded plan (a JSON copy) never applies or recovers either.
        self.assertEqual(
            self.code(lambda: _entries(dict(public))),
            "project.layout.prospective_apply",
        )

    def test_planned_source_row_is_exactly_its_link_fact(self):
        value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        fact = dict(predecessor._thaw(value.created[_REFERENCE]))
        row = {**fact, "planned": value.identity, "stamp": None}
        content = value.contents[_REFERENCE]
        predecessor.require_planned_row(value, _REFERENCE, row, content)
        for forged, data in (
            ({**row, "stamp": (1, 2, 3, 4, 5, 6, 1)}, content),
            ({**row, "planned": "sha256:" + "2" * 64}, content),
            ({**row, "mode": 0o777}, content),
            ({**row, "identity": "sha256:" + "3" * 64}, content),
            (row, content + b" "),
        ):
            with self.subTest(forged=forged):
                self.assertEqual(
                    self.code(
                        lambda f=forged, d=data: predecessor.require_planned_row(
                            value, _REFERENCE, f, d
                        )
                    ),
                    "project.layout.predecessor_invalid",
                )

    def test_forged_planned_framework_token_refuses_to_decode(self):
        from literate_ai.adapters.project_layout_framework_plan import (
            decode_framework_authority_plan,
        )

        _value, _plan, public, _selection = self.plan()
        for token in (
            {"planned": public["framework_node"]["planned"]},
            {**public["framework_node"], "mode": 0o70000},
            {**public["framework_node"], "extra": 1},
        ):
            with self.subTest(token=token):
                self.assertEqual(
                    self.code(
                        lambda t=token: decode_framework_authority_plan(
                            {**public, "framework_node": t}
                        )
                    ),
                    "project.layout.framework_plan_invalid",
                )

    def test_changed_predecessor_source_refuses_the_selection(self):
        from literate_ai.adapters.project_layout_framework_ingress import (
            require_current_observed_framework_selection,
        )

        _value, _plan, _public, selection = self.plan()
        path = self.root / ".literate" / "repository-parent.json"
        path.write_bytes(path.read_bytes() + b" ")
        with modeled_origin():
            self.assertIn(
                self.code(
                    lambda: require_current_observed_framework_selection(selection)
                ),
                {"project.layout.plan_stale", "project.layout.capture_changed"},
            )

    def roundtrip(self, *, git):
        """Planned == native-after-real-metadata-apply, but declared effects."""
        from literate_ai.contracts import canonical_identity

        if git:
            commit(self.root)
        value, plan, planned, planned_selection = self.plan()
        self.assertTrue(planned["applicable"])
        live, live_selection, journal, intent = self.applied_native(plan, git=git)
        self.assertTrue(live["applicable"])
        # (1) The framework directory: planned token vs the journal-declared
        # created node (``future_node``), same planned mode.
        token = planned["framework_node"]
        self.assertEqual(token["planned"], value.identity)
        self.assertEqual(list(live["framework_node"][:2]), intent["future_node"][:2])
        self.assertEqual(token["mode"], live["framework_node"][2] & 0o7777)
        self.assertEqual(planned["root_node"], live["root_node"])
        # (2) OPEN FINDING (logged, not acceptance): the live coordinate map
        # additionally names ONLY the metadata owner's LEGACY-coordinate lock
        # residue at the root. Each is the legacy twin of a custody-declared
        # ``litai/`` lock, but the journal's custody record does not declare
        # the legacy coordinates themselves, so no consumer may admit them yet
        # (never by name). Pinned exactly so any other difference fails.
        locks = set(predecessor.metadata_lock_declarations(self.root, journal))
        planned_map = dict(planned_selection.coordinate_map)
        live_map = dict(live_selection.coordinate_map)
        extra = set(live_map) - set(planned_map)
        self.assertEqual(
            extra,
            {
                ".literate.project.json.write.lock",
                ".literate/conversion-authority.lock",
            },
        )
        self.assertLessEqual({"litai/" + path for path in extra}, locks)
        self.assertFalse(extra & locks)
        self.assertEqual({k: live_map[k] for k in planned_map}, planned_map)
        # (3) Every action row is equal but its projection identity. DIAGNOSTIC
        # ONLY (not normalized-closure acceptance): the file/definition
        # projection identities recompute exactly from the live rows over the
        # planned coordinate map, i.e. they differ only through the OPEN lock
        # residue of (2). Acceptance needs journal-issued custody for those
        # legacy coordinates and a fresh native plan equal under declared
        # normalization only.
        for group in _ACTIONS:
            self.assertEqual(set(planned[group]), set(live[group]), group)
            for path, row in live[group].items():
                expected = planned[group][path]
                self.assertEqual(
                    {k: v for k, v in row.items() if k != "projection_identity"},
                    {k: v for k, v in expected.items() if k != "projection_identity"},
                )
                if "projection_identity" not in row or row["projection"] not in {
                    "current-project-definition",
                    "original-bytes",
                    "legacy-delegate",
                    "finite-template",
                }:
                    continue
                if row["projection"] == "current-project-definition":
                    recomputed = canonical_identity(
                        {
                            "domain": "existing-framework-definition-projection-v1",
                            "from": row["from"],
                            "to": row["to"],
                            "resources": live["resource_selection_identity"],
                            "coordinates": planned_map,
                        }
                    ).uri
                    self.assertEqual(recomputed, expected["projection_identity"])
                    continue
                recomputed = canonical_identity(
                    {
                        "domain": "existing-framework-file-projection-v1",
                        "source": path,
                        "destination": row.get("destination", path),
                        "from": row["from"],
                        "to": row["to"],
                        "source_proof": row["source_proof"],
                        "coordinates": planned_map,
                        "projection": row["projection"],
                    }
                ).uri
                self.assertEqual(recomputed, expected["projection_identity"], path)
        # (4) Nothing else differs (identities derive from the above).
        ignored = {"framework_node", "inventory_identity", "plan_identity", *_ACTIONS}
        self.assertEqual(
            {k: v for k, v in planned.items() if k not in ignored},
            {k: v for k, v in live.items() if k not in ignored},
        )

    def test_planned_equals_applied_without_git(self):
        self.roundtrip(git=False)

    def test_planned_equals_applied_in_git(self):
        self.roundtrip(git=True)


if __name__ == "__main__":
    unittest.main()

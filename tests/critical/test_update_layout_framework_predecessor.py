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
_ROOT_LOCKS = {
    ".literate.project.json.write.lock",
    ".literate/conversion-authority.lock",
}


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
                    "pending_qualification": [],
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

    def applied_native(self, plan, *, git, custody=True):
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
                    "pending_qualification": [],
                    "project": str(self.root),
                    "update_plan_identity": "sha256:" + "0" * 64,
                    "steps": [
                        {"owner": "metadata", "plan_identity": plan["plan_identity"]}
                    ],
                },
            )
            options["metadata_journal"] = plan["plan_identity"]
        journal, intent = _load_journal(coordination, plan["plan_identity"])
        if custody:
            # F3: the owner's journal-issued custody of its root lock files.
            options["lock_custody"] = journal
        with modeled_origin():
            public, selection = read_existing_framework_authority(self.root, **options)
        self.addCleanup(close_observed_framework_selection, selection)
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
        """Planned == native after the REAL metadata apply, the WHOLE public
        plan: actions, projections, coordinate map, header inventory identity
        (one shared framework-header producer) and the plan identity
        recomputed after the ONLY declared normalization (the journal-
        declared framework directory node -> its planned token), under
        journal-issued root-lock admission (F3).

        SCOPE: the framework selection's public plan only; P_fw issue and the
        composer's normalize_declared closure over P_fw remain OPEN."""
        if git:
            commit(self.root)
        value, plan, planned, planned_selection = self.plan()
        self.assertTrue(planned["applicable"])
        live, live_selection, journal, intent = self.applied_native(plan, git=git)
        self.assertTrue(live["applicable"])
        # The ONLY declared normalization: the framework directory the
        # metadata journal declares CREATED (``future_node``) is the planned
        # token with the planned mode.
        token = planned["framework_node"]
        self.assertEqual(token["planned"], value.identity)
        self.assertEqual(list(live["framework_node"][:2]), intent["future_node"][:2])
        self.assertEqual(token["mode"], live["framework_node"][2] & 0o7777)
        normalized = {**live, "framework_node": token}
        # Root lock residue: admitted ONLY through the journal-issued custody
        # (both root lock coordinates are declared, never by name).
        locks = set(predecessor.metadata_lock_declarations(self.root, journal))
        self.assertLessEqual(_ROOT_LOCKS, locks)
        # Exact coordinate map and every action row, projection identities
        # included; the plan/inventory identities derive from different
        # observers' input headers (prospective observation vs native header).
        self.assertEqual(
            dict(live_selection.coordinate_map), dict(planned_selection.coordinate_map)
        )
        from literate_ai.contracts import canonical_identity

        del normalized["plan_identity"]
        normalized["plan_identity"] = canonical_identity(normalized).uri
        self.assertEqual(normalized, planned)

    def test_root_lock_residue_without_custody_is_never_admitted(self):
        commit(self.root)
        _value, plan, planned, planned_selection = self.plan()
        live, live_selection, _journal, _intent = self.applied_native(
            plan, git=True, custody=False
        )
        self.assertEqual(
            set(live_selection.coordinate_map) - set(planned_selection.coordinate_map),
            _ROOT_LOCKS,
        )

    def test_substituted_root_lock_refuses(self):
        commit(self.root)
        _value, plan, _planned, _selection = self.plan()
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )

        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        journal, _intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        lock = self.root / ".literate.project.json.write.lock"
        content = lock.read_bytes()
        lock.unlink()
        lock.write_bytes(content)
        with modeled_origin():
            self.assertEqual(
                self.code(
                    lambda: read_existing_framework_authority(
                        self.root, lock_custody=journal
                    )
                ),
                "project.layout.foreign_state",
            )

    def test_planned_equals_applied_without_git(self):
        self.roundtrip(git=False)

    def test_planned_equals_applied_in_git(self):
        self.roundtrip(git=True)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ConvertedPredecessorStepSevenTests(unittest.TestCase):
    """Step 7 on a CURRENT-source converted legacy-root fixture.

    Fixture: the CURRENT e2e ``_LegacyMigrationInitializationAdapter`` with a
    placeholder origin modelled as the running origin (Git). NOT published
    1.3.1, NOT native-platform qualification.

    The recorded-wrapper Component transition plans against P_meta: its
    catalog is loaded by the generic owner from the LIVE legacy manifest,
    which must be exactly the source P_meta removes (bytes bound by its plan
    identity), with every catalog input identical under P's planned project.
    The converted project is then APPLICABLE and its whole public plan equals
    the fresh native plan after the real metadata apply under the ONLY
    declared normalization (framework directory node -> planned token).
    """

    def setUp(self):
        from tests.e2e import test_retained_harness_receipts as converted

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "converted"
        converted._legacy_project(self.root)
        converted._adapter().initialize(
            self.root,
            flavor_selectors=converted._selectors(self.root),
            source_intelligence_provider="none",
            convert=True,
        )
        commit(self.root)
        self.origin = converted._origin()

    def planned(self):
        from literate_ai.adapters.project_layout_framework_ingress import (
            observe_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )
        from tests.critical.test_update_layout_composer import census

        value, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        self.assertTrue(plan["applicable"])
        before = census(self.root)
        with patch.object(resources, "_read_current_origin", return_value=self.origin):
            public, selection = observe_existing_framework_authority(
                observe_project_layout(self.root, predecessor=value)
            )
        self.addCleanup(close_observed_framework_selection, selection)
        self.assertEqual(census(self.root), before)  # planning wrote nothing
        return value, plan, public, selection

    def test_converted_project_plans_and_equals_the_native_plan(self):
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )
        from literate_ai.contracts import canonical_identity

        value, plan, planned, planned_selection = self.planned()
        self.assertTrue(planned["applicable"])
        # The converted wrapper Component really is planned (not skipped).
        self.assertEqual(
            [row.source_kind for row in planned_selection.component_endpoints],
            ["recorded-wrapper"],
        )
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        journal, intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        with patch.object(resources, "_read_current_origin", return_value=self.origin):
            live, live_selection = read_existing_framework_authority(
                self.root, lock_custody=journal
            )
        self.addCleanup(close_observed_framework_selection, live_selection)
        self.assertTrue(live["applicable"])
        token = planned["framework_node"]
        self.assertEqual(token["planned"], value.identity)
        self.assertEqual(list(live["framework_node"][:2]), intent["future_node"][:2])
        normalized = {**live, "framework_node": token}
        del normalized["plan_identity"]
        normalized["plan_identity"] = canonical_identity(normalized).uri
        self.assertEqual(normalized, planned)
        self.assertEqual(
            dict(live_selection.coordinate_map), dict(planned_selection.coordinate_map)
        )

    def test_changed_live_manifest_never_joins_the_planned_catalog(self):
        # An edit of the live legacy manifest after P_meta is issued:
        # the catalog owner would load it, but it is no longer the source P
        # removes; the issuing owner's currentness refuses before any join.
        from literate_ai.adapters.project_layout_framework_ingress import (
            observe_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )

        value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        manifest = self.root / "literate.project.json"
        data = manifest.read_bytes()
        manifest.write_bytes(data + b"\n")
        with patch.object(resources, "_read_current_origin", return_value=self.origin):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                observe_existing_framework_authority(
                    observe_project_layout(self.root, predecessor=value)
                )
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class InitializedComponentPredecessorParityTests(unittest.TestCase):
    """Initialized-Component capture in predecessor mode (step 7).

    Fixture: CURRENT-source ``LEGACY_ROOT_FIXTURE`` starter (``empty=False``)
    with the initialized ``samples/hello-component``. The capture now admits
    P's planned leaves (``litai/.literate/update-bases.json``) ONLY as exact
    link facts under the issuing owner's currentness, and the typed census is
    no fake coordinate. On this fixture the NATIVE owner refuses typed (the
    initialization baseline names the starter's producer lock/audit, which
    no item proof covers); the prospective plan must refuse identically.
    """

    def test_prospective_refusal_equals_native(self):
        from literate_ai.adapters.project_initialization import (
            FilesystemProjectInitializationAdapter,
        )
        from literate_ai.adapters.project_layout_framework_ingress import (
            observe_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )
        from tests.support import fixtures_test_repository_initialization_e2e as fx

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve() / "starter"
        FilesystemProjectInitializationAdapter(
            standard_binding_provider=lambda: None,
            initialization_origin_provider=fx.origin,
            repository_lineage_resolver=lambda selection: fx.RepositoryLineage(
                selection, (), ()
            ),
        ).initialize(
            root,
            flavor_selectors=("+python", "+macos"),
            source_intelligence_provider="none",
            empty=False,
            parent_selection=fx.RepositoryParentSelection.root(),
            _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE,
        )
        self.assertTrue((root / "samples/hello-component/component.md").is_file())
        commit(root)
        value, plan = predecessor.metadata_predecessor(root, (_REFERENCE,))
        with modeled_origin():
            with self.assertRaises(ProjectLayoutPlanError) as planned:
                observe_existing_framework_authority(
                    observe_project_layout(root, predecessor=value)
                )
            apply_legacy_layout_migration(
                root,
                plan["plan_identity"],
                acknowledge=True,
                references=(_REFERENCE,),
                place_forward_skills=False,
            )
            journal, _intent = _load_journal(
                layout_coordination(root), plan["plan_identity"]
            )
            with self.assertRaises(ProjectLayoutPlanError) as native:
                read_existing_framework_authority(root, lock_custody=journal)
        self.assertEqual(
            (planned.exception.code, planned.exception.message),
            (native.exception.code, native.exception.message),
        )
        self.assertEqual(
            planned.exception.code,
            "project.layout.initialized_component_capture_unavailable",
        )

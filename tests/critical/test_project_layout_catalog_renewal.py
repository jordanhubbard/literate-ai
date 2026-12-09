"""Actual catalog pair renewal in a fresh process and native original recovery.

Fixture declarations model historical initialization/import origin. Production
normal factories, journals, publication, checks and native inodes are real.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters import project_layout_catalog_renewal as renewal
from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters.component_lock_planning import (
    ComponentLockPlanningError,
    FilesystemComponentLockPlanner,
)
from literate_ai.adapters.project_layout_lease import current_layout_lease
from literate_ai.adapters.project_layout_migration import (
    apply_legacy_layout_migration,
    plan_legacy_layout_migration,
    recover_legacy_layout_migration,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.projects import ProjectConfigurationStore
from tests.critical import test_project_layout_mixed_component_channels as support
from tests.support.fixtures_test_component_lock_planning import _flavor_variant

CHILD = """
import json,sys
from pathlib import Path
from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters.project_layout_catalog_renewal import (
    renew_placed_catalog_component,
)
from literate_ai.adapters.component_lock_planning import FilesystemComponentLockPlanner
from literate_ai.adapters.project_layout_lease import current_layout_lease
from literate_ai.projects import ProjectConfigurationStore
root=Path(sys.argv[1]); expected=sys.argv[2]
with ProjectConfigurationStore.layout_lock(root):
    prepared=operations.prepare_component_lock(root/'litai/components/peer',
        target='macos-host',flavors=('+flavor://literate-ai/lang-python-alternate',),
        flavor_roots=(root/'flavors',),
        planner=FilesystemComponentLockPlanner())
    result=renew_placed_catalog_component(root,expected,prepared=prepared,
        layout_lease=current_layout_lease(root))
print(json.dumps(result))
"""


class CatalogRenewalTests(unittest.TestCase):
    def fixture(self, *, alternate=True):
        helper = support.MixedComponentChannelTests("runTest")
        self.addCleanup(helper.doCleanups)
        project, original, inodes = helper.fixture()
        if alternate:
            _flavor_variant(
                project.root / "flavors/lang-python",
                project.root / "flavors/lang-python-alternate",
                name="lang-python-alternate",
                value="python",
            )
        plan = plan_legacy_layout_migration(
            project.root, (), place_forward_skills=False, place_imported_catalogs=True
        )
        self.assertTrue(plan["applicable"], plan["blocked_references"])
        result = apply_legacy_layout_migration(
            project.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(),
            place_forward_skills=False,
            place_imported_catalogs=True,
        )
        self.assertTrue(result["applied"])
        journal, intent = native._decode_intent(project.root, plan["plan_identity"])
        return project, original, inodes, plan, journal, intent

    def prepare(self, project):
        return operations.prepare_component_lock(
            project.root / "litai/components/peer",
            target="macos-host",
            flavors=("+flavor://literate-ai/lang-python-alternate",),
            flavor_roots=(project.root / "flavors",),
            planner=FilesystemComponentLockPlanner(),
        )

    def recover(self, project, original, inodes, plan):
        for _repeat in range(2):
            recover_legacy_layout_migration(
                project.root, plan["plan_identity"], acknowledge=True
            )
        for path, payload in original.items():
            self.assertEqual((project.root / path).read_bytes(), payload)
            self.assertEqual((project.root / path).stat().st_ino, inodes[path])

    @unittest.skipUnless(
        os.name == "posix", "exclusive legacy migration requires POSIX custody"
    )
    def test_fresh_process_renews_actual_pair_without_rebasing_original_history(self):
        project, original, inodes, plan, journal, intent = self.fixture()
        history = (journal / "intent.json").read_bytes()
        historical = {
            row["slot"]: (
                (journal / "history" / row["slot"]).read_bytes(),
                (journal / "history" / row["slot"]).stat().st_ino,
            )
            for row in intent["history"].values()
        }
        environment = dict(os.environ)
        repository = Path(__file__).parents[2]
        environment["PYTHONPATH"] = str(repository / "src")
        process = subprocess.run(
            [sys.executable, "-c", CHILD, str(project.root), plan["plan_identity"]],
            cwd=repository,
            env=environment,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        result = json.loads(process.stdout)
        self.assertTrue(result["current"])
        self.assertTrue(result["writes"])
        self.assertFalse(result["qualification"])
        self.assertEqual((journal / "intent.json").read_bytes(), history)
        for slot, (payload, inode) in historical.items():
            self.assertEqual((journal / "history" / slot).read_bytes(), payload)
            self.assertEqual((journal / "history" / slot).stat().st_ino, inode)
        with ProjectConfigurationStore.layout_lock(project.root):
            prepared = self.prepare(project)
            planner, target, flavors, roots = (
                operations.require_original_prepared_component_lock(prepared)
            )
            checked, status = operations.operate_component_lock(
                prepared,
                target=target,
                flavors=flavors,
                flavor_roots=roots,
                planner=planner,
                check=True,
                difference=False,
            )
            self.assertEqual(status, 0)
            self.assertTrue(checked["current"])
        self.recover(project, original, inodes, plan)

    @unittest.skipUnless(
        os.name == "posix", "exclusive legacy migration requires POSIX custody"
    )
    def test_fresh_current_pair_preserves_inodes_without_a_renewal_journal(self):
        project, original, inodes, plan, _journal, _intent = self.fixture(
            alternate=False
        )
        paths = [
            project.root / "litai/components/peer" / name
            for name in (
                "component.lock.json",
                "component.resolution-audit.macos-host.json",
            )
        ]
        native = [path.stat().st_ino for path in paths]
        environment = dict(os.environ)
        repository = Path(__file__).parents[2]
        environment["PYTHONPATH"] = str(repository / "src")
        program = CHILD.replace(
            "flavors=('+flavor://literate-ai/lang-python-alternate',)", "flavors=()"
        )
        result = subprocess.run(
            [sys.executable, "-c", program, str(project.root), plan["plan_identity"]],
            cwd=repository,
            env=environment,
            capture_output=True,
            text=True,
            timeout=180,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["current"])
        self.assertFalse(report["writes"])
        self.assertIsNone(report["journal"])
        self.assertEqual([path.stat().st_ino for path in paths], native)
        self.recover(project, original, inodes, plan)

    @unittest.skipUnless(
        os.name == "posix", "exclusive legacy migration requires POSIX custody"
    )
    def test_copied_preparation_and_new_git_boundary_refuse_before_intent(self):
        project, original, inodes, plan, journal, intent = self.fixture()
        with ProjectConfigurationStore.layout_lock(project.root):
            prepared = self.prepare(project)
            with self.assertRaises(ComponentLockPlanningError):
                renewal.renew_placed_catalog_component(
                    project.root,
                    plan["plan_identity"],
                    prepared=copy.copy(prepared),
                    layout_lease=current_layout_lease(project.root),
                )
            marker = prepared.component_root / ".git"
            marker.mkdir()
            try:
                with self.assertRaises(ProjectLayoutPlanError):
                    renewal.renew_placed_catalog_component(
                        project.root,
                        plan["plan_identity"],
                        prepared=prepared,
                        layout_lease=current_layout_lease(project.root),
                    )
            finally:
                marker.rmdir()  # exact synthetic boundary, no other content
        self.assertEqual(
            list((project.root / "litai/.literate").glob("catalog-renewal-*")), []
        )
        self.recover(project, original, inodes, plan)


@unittest.skipUnless(
    os.name == "posix", "exclusive legacy migration requires POSIX custody"
)
class CatalogRenewalHeldStageSwapTests(unittest.TestCase):
    """The catalog-owner analogue of ``RenewalHeldStageSwapTests``
    (RENEWAL-INTEGRATION-PLAN §4 REVISION 2, core-15 held stage): a REAL
    substitution of the catalog renewal owner's top stage
    (``litai/.literate/.catalog-renewal-*``, renamed outside, a FOREIGN 0700
    stage with pre-made 0700 ``before``/``after`` areas installed at its
    path) is never written. Armed (A) right after ``hold_owned_staging``
    yields, at the owner's first ``require_stage_bound``; (B) at the first
    source read after that bind. The foreign stage and its areas stay EMPTY,
    the original stage is preserved, the refusal carries
    ``directory_creation_unproved`` and no ``catalog-renewal-`` journal is
    published. Arms observe code objects through a profiler only (nothing
    the renewal closure or a delegate pin binds is replaced)."""

    def setUp(self):
        helper = CatalogRenewalTests("runTest")
        self.addCleanup(helper.doCleanups)
        self.helper = helper
        self.project, _original, _inodes, self.plan, _journal, _intent = (
            helper.fixture()
        )

    def _counter(self, arm_on_open):
        from literate_ai.adapters import project_layout_filesystem as common
        from literate_ai.adapters import project_layout_migration as migration

        record = {"binds": 0}
        bind_code = common.require_stage_bound.__code__
        # int20 (H): ``migration._file`` is wrapped by the observation owner
        # (``@_owner("migration.file")``, a ``functools.wraps`` variadic
        # wrapper whose frame has no ``path``). The arm profiles the ORIGINAL
        # read boundary (the exact ``__wrapped__`` code object, whose frame
        # binds ``path``), identity-bound to the installed wrapper; neither is
        # replaced or unwrapped, and the observation still runs.
        installed = migration._file
        original_read = installed.__wrapped__
        self.assertIsNot(original_read, installed)
        self.assertFalse(hasattr(original_read, "__wrapped__"))
        read_code = original_read.__code__
        self.assertIn("path", read_code.co_varnames[: read_code.co_argcount])

        def held_stage():
            held = [root for root, _fds in common._HELD_STAGE.get()]
            if len(held) == 1 and held[0].name.startswith(".catalog-renewal-"):
                return held[0]
            return None

        def swap(stage):
            original = self.project.root.parent / ("original" + stage.name)
            record.update(stage=stage, original=original)
            os.rename(stage, original)
            stage.mkdir(mode=0o700)
            for area in os.listdir(original):
                (stage / area).mkdir(mode=0o700)
            record["foreign"] = {
                str(path.relative_to(stage)): path.lstat().st_ino
                for path in [stage, *stage.iterdir()]
            }
            record["original_members"] = sorted(os.listdir(original))

        def profile(frame, event, _arg):
            if "stage" in record or event not in ("call", "return"):
                return
            stage = held_stage()
            if stage is None:
                return
            code = frame.f_code
            if code is bind_code:
                if event == "call" and not arm_on_open:
                    swap(stage)
                elif event == "return":
                    record["binds"] += 1
            elif (
                arm_on_open
                and code is read_code
                and event == "call"
                and record["binds"]
                and migration._file is installed
                and installed.__wrapped__ is original_read
                and not Path(frame.f_locals["path"]).is_relative_to(stage)
            ):
                swap(stage)

        root = self.project.root
        with ProjectConfigurationStore.layout_lock(root):
            prepared = self.helper.prepare(self.project)
            prior = sys.getprofile()
            sys.setprofile(profile)
            try:
                record["result"] = renewal.renew_placed_catalog_component(
                    root,
                    self.plan["plan_identity"],
                    prepared=prepared,
                    layout_lease=current_layout_lease(root),
                )
            except Exception as error:  # asserted below
                record["error"] = error
            finally:
                # Restore any instrumentation active before the arm (int20 H).
                sys.setprofile(prior)
        return record

    def _assert_refused(self, record):
        self.assertIn("stage", record, "the substitution was never injected")
        self.assertNotIn("result", record, record.get("result"))
        # The ACTUAL structured refusal (int4 probe swap-chain.log: no wrapper,
        # no cause/context): exactly core's DirectoryCreationCustodyError with
        # its exact code. No repr/substring match.
        from literate_ai.adapters.project_layout_filesystem import (
            DirectoryCreationCustodyError,
        )

        error = record.get("error")
        self.assertIs(type(error), DirectoryCreationCustodyError, repr(error))
        self.assertEqual(error.code, "project.layout.directory_creation_unproved")
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        stage = record["stage"]
        self.assertEqual(stage.parent, self.project.root / "litai/.literate")
        self.assertEqual(
            {
                str(path.relative_to(stage)): path.lstat().st_ino
                for path in [stage, *stage.iterdir()]
            },
            record["foreign"],
        )
        self.assertEqual(sorted(os.listdir(stage)), ["after", "before"])
        for area in stage.iterdir():
            self.assertEqual(os.listdir(area), [], area)
        self.assertTrue(record["original"].is_dir())
        self.assertTrue(
            set(record["original_members"]) <= set(os.listdir(record["original"]))
        )
        # No catalog renewal journal was published next to the stage.
        self.assertEqual(
            [
                p.name
                for p in stage.parent.iterdir()
                if p.name.startswith("catalog-renewal-")
            ],
            [],
        )

    def test_stage_swapped_right_after_the_held_stage_yields_is_never_written(self):
        self._assert_refused(self._counter(arm_on_open=False))

    def test_stage_swapped_at_the_first_source_read_is_never_written(self):
        record = self._counter(arm_on_open=True)
        self.assertGreaterEqual(record["binds"], 1)
        self._assert_refused(record)

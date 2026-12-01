"""Real normal producers, native pair custody and restart recovery.

Initialization lineage/current distribution lookup use the established fixture
seams. No installed/native-build or supported-platform release claim is made.
"""

from __future__ import annotations

import copy
import os
import signal
import time
import traceback
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters import project_layout_framework_renewal as renewal
from literate_ai.adapters import project_layout_framework_transaction as framework
from literate_ai.adapters.component_lock_planning import (
    ComponentLockPlanningError,
    FilesystemComponentLockPlanner,
)
from literate_ai.adapters.project_layout_lease import current_layout_lease
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.projects import ProjectConfigurationStore
from tests.critical import test_project_layout_framework_component_journey as support


class FrameworkProducerRenewalTests(unittest.TestCase):
    def fixture(self, *, alternate=True):
        helper = support.FrameworkComponentJourneyTests("runTest")
        self.addCleanup(helper.doCleanups)
        project, public, selection = helper.fixture(alternate=alternate)
        (endpoint,) = selection.component_endpoints
        original = dict(selection.original_contents)
        with ProjectConfigurationStore.layout_lock(project.root):
            framework.apply_framework_authority(selection, public["plan_identity"])
        return project, public, endpoint, original

    def prepare(self, project, endpoint, *, alternate=True):
        return operations.prepare_component_lock(
            project.root / endpoint.destination_root,
            target="macos-host",
            flavors=("+flavor://literate-ai/lang-python-alternate",)
            if alternate
            else (),
            flavor_roots=(project.root / "flavors",),
            planner=FilesystemComponentLockPlanner(),
        )

    def renew(self, project, public, endpoint, prepared):
        return renewal.renew_framework_component(
            endpoint,
            ProjectConfigurationStore(project.root).read(),
            prepared=prepared,
            layout_lease=current_layout_lease(project.root),
            plan_identity=public["plan_identity"],
        )

    def recover(self, project, public, original):
        with ProjectConfigurationStore.layout_lock(project.root):
            report = framework.recover_framework_authority(
                project.root, public["plan_identity"]
            )
        self.assertTrue(report["rolled_back"])
        for path, payload in original.items():
            self.assertEqual((project.root / path).read_bytes(), payload)
        # A renewed-pair journal remains history after the original placement is
        # restored; it must not make idempotent framework recovery adopt a path.
        with ProjectConfigurationStore.layout_lock(project.root):
            self.assertTrue(
                framework.recover_framework_authority(
                    project.root, public["plan_identity"]
                )["rolled_back"]
            )

    @unittest.skipUnless(
        os.name == "posix", "exclusive legacy migration requires POSIX custody"
    )
    def test_real_normal_pair_renewal_has_exact_history_and_framework_recovery(self):
        project, public, endpoint, original = self.fixture()
        with ProjectConfigurationStore.layout_lock(project.root):
            prepared = self.prepare(project, endpoint)
            result = self.renew(project, public, endpoint, prepared)
            self.assertTrue(result["current"])
            self.assertTrue(result["writes"])
            self.assertFalse(result["finalized"])
            journal, intent = framework._decode(project.root, public["plan_identity"])
            for path, payload in endpoint.original_contents.items():
                self.assertEqual(
                    (journal / "before" / intent["entries"][path]["slot"]).read_bytes(),
                    payload,
                )
            with self.assertRaises(ProjectLayoutPlanError):
                self.renew(project, public, endpoint, prepared)
        self.recover(project, public, original)

    @unittest.skipUnless(
        os.name == "posix", "exclusive legacy migration requires POSIX custody"
    )
    def test_original_current_pair_needs_no_journal_and_no_inode_change(self):
        project, public, endpoint, original = self.fixture(alternate=False)
        before = {
            path: (project.root / ("litai/" + path)).stat().st_ino
            for path in endpoint.records
        }
        with ProjectConfigurationStore.layout_lock(project.root):
            result = self.renew(
                project,
                public,
                endpoint,
                self.prepare(project, endpoint, alternate=False),
            )
        self.assertFalse(result["writes"])
        self.assertIsNone(result["journal"])
        self.assertEqual(
            before,
            {
                path: (project.root / ("litai/" + path)).stat().st_ino
                for path in endpoint.records
            },
        )
        self.recover(project, public, original)

    @unittest.skipUnless(
        os.name == "posix", "exclusive legacy migration requires POSIX custody"
    )
    def test_copied_normal_preparation_cannot_create_intent(self):
        project, public, endpoint, original = self.fixture()
        with ProjectConfigurationStore.layout_lock(project.root):
            prepared = self.prepare(project, endpoint)
            with self.assertRaises(ComponentLockPlanningError):
                self.renew(project, public, endpoint, copy.copy(prepared))
        self.assertEqual(
            list((project.root / "litai/.literate").glob("framework-renewal-*")), []
        )
        self.recover(project, public, original)

    @unittest.skipUnless(
        hasattr(os, "fork"), "actual POSIX child exit; Windows qualification separate"
    )
    def test_actual_child_exit_after_each_normal_pair_move_recovers_on_parent_restart(
        self,
    ):
        # Every audit-before/audit-after/lock-before/lock-after rename is real.
        # _exit releases the actual child's OS locks without Python unwinding.
        for boundary in range(1, 5):
            with self.subTest(boundary=boundary):
                project, public, endpoint, original = self.fixture()
                pid = os.fork()
                if pid == 0:
                    try:
                        move = renewal._move
                        count = 0

                        def exit_at_boundary(
                            *args, move=move, boundary=boundary, **kwargs
                        ):
                            nonlocal count
                            result = move(*args, **kwargs)
                            count += 1
                            if count == boundary:
                                os._exit(77)
                            return result

                        with ProjectConfigurationStore.layout_lock(project.root):
                            prepared = self.prepare(project, endpoint)
                            with patch.object(renewal, "_move", exit_at_boundary):
                                self.renew(project, public, endpoint, prepared)
                        os._exit(0)
                    except BaseException:
                        traceback.print_exc()
                        os._exit(78)
                deadline = time.monotonic() + 180
                status = None
                while time.monotonic() < deadline:
                    found, value = os.waitpid(pid, os.WNOHANG)
                    if found == pid:
                        status = value
                        break
                    time.sleep(0.05)
                if status is None:
                    os.kill(pid, signal.SIGKILL)  # this test's exact fork child only
                    os.waitpid(pid, 0)
                    self.fail("owned renewal child exceeded declared 180s deadline")
                self.assertTrue(os.WIFEXITED(status))
                self.assertEqual(os.WEXITSTATUS(status), 77)
                self.recover(project, public, original)


@unittest.skipUnless(
    __import__("sys").platform.startswith("linux"), "Linux held-stage custody"
)
class RenewalHeldStageSwapTests(unittest.TestCase):
    """RENEWAL-INTEGRATION-PLAN §4 REVISION 2 step 5 (core-15 held stage):
    a REAL substitution of the renewal owner's top stage (renamed outside, a
    FOREIGN 0700 stage with pre-made 0700 areas installed at its path) is
    never written. Armed (A) right after ``hold_owned_staging`` yields, at the
    owner's first ``require_stage_bound``; (B) at the first source read after
    that bind. The foreign stage and its areas stay EMPTY, the original stage
    is preserved, the refusal carries ``directory_creation_unproved`` and no
    renewal journal is published. Arms observe OS calls only (no renewal
    closure binding is patched)."""

    def setUp(self):
        helper = FrameworkProducerRenewalTests("runTest")
        self.addCleanup(helper.doCleanups)
        self.helper = helper
        self.project, self.public, self.endpoint, _ = helper.fixture()

    def _counter(self, arm_on_open):
        # Armed by a PROFILER on the real code objects: nothing the renewal
        # closure (or any delegate pin) binds is replaced.
        import sys

        from literate_ai.adapters import project_layout_filesystem as common
        from literate_ai.adapters import project_layout_migration as migration

        record = {"binds": 0}
        bind_code = common.require_stage_bound.__code__
        read_code = migration._file.__code__

        def held_stage():
            held = [root for root, _fds in common._HELD_STAGE.get()]
            if len(held) == 1 and held[0].name.startswith(".framework-renewal-"):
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
                and not Path(frame.f_locals.get("path", stage)).is_relative_to(stage)
            ):
                swap(stage)

        from literate_ai.projects import ProjectConfigurationStore

        with ProjectConfigurationStore.layout_lock(self.project.root):
            prepared = self.helper.prepare(self.project, self.endpoint)
            sys.setprofile(profile)
            try:
                record["result"] = self.helper.renew(
                    self.project, self.public, self.endpoint, prepared
                )
            except Exception as error:  # asserted below
                record["error"] = error
            finally:
                sys.setprofile(None)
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
        self.assertEqual(
            {
                str(path.relative_to(stage)): path.lstat().st_ino
                for path in [stage, *stage.iterdir()]
            },
            record["foreign"],
        )
        for area in stage.iterdir():
            self.assertEqual(os.listdir(area), [], area)
        self.assertTrue(record["original"].is_dir())
        self.assertTrue(
            set(record["original_members"]) <= set(os.listdir(record["original"]))
        )
        # No renewal journal was published next to the stage (the owner's
        # journal coordinate is ``framework-renewal-<digest>``).
        self.assertEqual(
            [
                p.name
                for p in stage.parent.iterdir()
                if p.name.startswith("framework-renewal-")
            ],
            [],
        )

    def test_stage_swapped_right_after_the_held_stage_yields_is_never_written(self):
        self._assert_refused(self._counter(arm_on_open=False))

    def test_stage_swapped_at_the_first_source_read_is_never_written(self):
        record = self._counter(arm_on_open=True)
        self.assertGreaterEqual(record["binds"], 1)
        self._assert_refused(record)

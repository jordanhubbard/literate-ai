"""One closing observation pass per complete nested currentness guard call."""

import unittest
from unittest import mock

import literate_ai.projects as projects


class ProjectGuardObservationPassTests(unittest.TestCase):
    def test_nested_passes_and_guards_join_one_closing_frame(self) -> None:
        closed = []
        actual = projects._require_project_observation_pass_current

        def closing(frame):
            closed.append(frame)
            return actual(frame)

        with mock.patch.object(
            projects, "_require_project_observation_pass_current", closing
        ):
            with projects.project_guard_observation_pass("guard.changed"):
                guard = projects._project_observation_pass()
                self.assertIsNotNone(guard)
                with projects.project_observation_pass():
                    self.assertIs(projects._project_observation_pass(), guard)
                with projects.project_guard_observation_pass("inner.changed"):
                    self.assertIs(projects._project_observation_pass(), guard)
                self.assertEqual(closed, [])
            self.assertEqual(closed, [guard])
            self.assertIsNone(projects._project_observation_pass())

            # Outside a guard, ordinary passes keep their own closing frames.
            with projects.project_observation_pass():
                outer = projects._project_observation_pass()
                with projects.project_observation_pass():
                    inner = projects._project_observation_pass()
            self.assertIsNot(inner, outer)
            self.assertEqual(closed[1:], [inner, outer])

    def test_change_seen_at_close_refuses_with_the_guard_code(self) -> None:
        with (
            mock.patch.object(
                projects,
                "_require_project_observation_pass_current",
                side_effect=projects.ProjectError("project.manifest_stale", "changed"),
            ),
            self.assertRaisesRegex(ValueError, "^guard.changed$") as raised,
        ):
            with projects.project_guard_observation_pass("guard.changed"):
                with projects.project_observation_pass():
                    pass
        self.assertIsInstance(raised.exception.__cause__, projects.ProjectError)
        self.assertIsNone(projects._project_observation_pass())

    def test_errors_inside_the_guard_are_not_relabelled(self) -> None:
        with self.assertRaises(projects.ProjectError):
            with projects.project_guard_observation_pass("guard.changed"):
                raise projects.ProjectError("project.invalid", "inside")
        self.assertIsNone(projects._project_observation_pass())

    def test_guard_results_are_computed_once_and_recomputed_at_close(self) -> None:
        values = iter((1, 1, 1, 2, 3))
        calls = []

        def compute():
            calls.append(None)
            return next(values)

        self.assertEqual(projects.project_guard_result(("k",), compute), 1)
        self.assertEqual(len(calls), 1)
        with projects.project_guard_observation_pass("guard.changed"):
            self.assertEqual(projects.project_guard_result(("k",), compute), 1)
            with projects.project_guard_observation_pass("inner.changed"):
                self.assertEqual(projects.project_guard_result(("k",), compute), 1)
            self.assertEqual(len(calls), 2)
        self.assertEqual(len(calls), 3)  # The close recomputed it once.
        self.assertIsNone(projects._project_observation_pass())

        # A result that differs when the guard closes refuses the whole call.
        with self.assertRaisesRegex(ValueError, "^guard.changed$"):
            with projects.project_guard_observation_pass("guard.changed"):
                projects.project_guard_result(("k",), compute)

    def test_a_check_failing_at_close_still_raises(self) -> None:
        state = {"current": True}

        def check():
            if not state["current"]:
                raise RuntimeError("tool changed")

        with self.assertRaisesRegex(RuntimeError, "tool changed"):
            with projects.project_guard_observation_pass("guard.changed"):
                projects.project_guard_result(("tool",), check)
                state["current"] = False
                projects.project_guard_result(("tool",), check)
        self.assertIsNone(projects._project_observation_pass())


if __name__ == "__main__":
    unittest.main()

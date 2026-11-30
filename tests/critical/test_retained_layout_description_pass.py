"""One read-only guard call shares, then re-closes, forest description checks."""

from __future__ import annotations

import threading
import unittest

from literate_ai.adapters import retained_layout_description_pass as passes


class _Owner:
    pass


class DescriptionPassTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.value, self.seal = _Owner(), object(), object()
        self.calls = []
        self.changed = False

    def require(self, value, seal):
        self.calls.append((value, seal))
        if self.changed:
            raise ValueError("descriptions changed")

    def observe(self):
        passes.shared_description(self.owner, self.value, self.seal, self.require)

    def test_outside_a_scope_every_observation_compares(self):
        self.observe()
        self.observe()
        self.assertEqual(len(self.calls), 2)

    def test_reused_observation_is_compared_again_before_the_guard_returns(self):
        @passes.description_pass
        def guard():
            self.observe()
            self.observe()
            self.observe()
            self.assertEqual(len(self.calls), 1)
            return "result"

        self.assertEqual(guard(), "result")
        self.assertEqual(len(self.calls), 2)

    def test_unreused_observation_adds_no_closing_comparison(self):
        with passes.description_scope():
            self.observe()
        self.assertEqual(len(self.calls), 1)

    def test_change_during_the_guard_refuses_that_guard_call(self):
        @passes.description_pass
        def guard():
            self.observe()
            self.changed = True
            self.observe()
            return "result"

        with self.assertRaisesRegex(ValueError, "descriptions changed"):
            guard()
        self.assertIsNone(passes._FRAME.get())

    def test_nested_scopes_join_the_outermost_and_new_objects_compare(self):
        with passes.description_scope():
            self.observe()
            with passes.description_scope():
                self.observe()
            self.assertEqual(len(self.calls), 1)
            replaced = self.value
            self.value = object()
            self.observe()
            self.assertEqual(len(self.calls), 2)
            self.value = replaced
        # Only the reused original value is compared again at close.
        self.assertEqual(len(self.calls), 3)
        self.assertIs(self.calls[-1][0], self.value)

    def test_failed_guard_skips_closing_and_clears_its_frame(self):
        with self.assertRaisesRegex(RuntimeError, "guard failed"):
            with passes.description_scope():
                self.observe()
                self.observe()
                raise RuntimeError("guard failed")
        self.assertEqual(len(self.calls), 1)
        self.assertIsNone(passes._FRAME.get())
        self.observe()
        self.assertEqual(len(self.calls), 2)

    def test_another_thread_sharing_the_context_never_reuses(self):
        with passes.description_scope():
            self.observe()
            frame = passes._FRAME.get()

            def foreign():
                token = passes._FRAME.set(frame)
                try:
                    self.observe()
                    self.observe()
                finally:
                    passes._FRAME.reset(token)

            thread = threading.Thread(target=foreign)
            thread.start()
            thread.join()
            self.assertEqual(len(self.calls), 3)
        self.assertEqual(len(self.calls), 3)


if __name__ == "__main__":
    unittest.main()

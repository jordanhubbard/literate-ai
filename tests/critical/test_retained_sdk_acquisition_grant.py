"""Local retained SDK acquisition grants carry a finite one-hour bound."""

import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.adapters import retained_project_sdk_runtime as runtime_module
from literate_ai.adapters.retained_project_sdk_runtime import RetainedProjectSdkRuntime


class RetainedSdkAcquisitionGrantTests(unittest.TestCase):
    def test_local_acquisition_deadline_is_one_hour_not_builder_default(self):
        session = object.__new__(RetainedProjectSdkRuntime)
        session._started = False
        session.receiver_context = None
        session.locks = ()
        session.owners = ()
        session.policy = SimpleNamespace(bindings=())
        session.require_current = lambda: None
        lock = SimpleNamespace(identity=SimpleNamespace(digest="d" * 64), nodes=())
        snapshot = SimpleNamespace(authority=SimpleNamespace(lock=lock))
        session._snapshots = lambda: (snapshot,)
        session.binding = SimpleNamespace(
            policy=SimpleNamespace(identity=SimpleNamespace(uri="sha256:policy"))
        )
        session.plan = SimpleNamespace(identity=SimpleNamespace(uri="sha256:plan"))
        session.cache_root = runtime_module.Path("/nonexistent")
        session.project = SimpleNamespace(
            definition=SimpleNamespace(source_intelligence=None)
        )
        session.environment = {}
        session.store = None
        captured = {}

        class Acquisition:
            def __init__(self, **options):
                captured.update(options)

            def __call__(self, _snapshot):
                raise RuntimeError("stop-after-construction")

        before = datetime.now(UTC)
        with patch.object(runtime_module, "NativeSdkProjectAcquisition", Acquisition):
            with self.assertRaisesRegex(RuntimeError, "stop-after-construction"):
                session.acquire()
        deadline = captured["authorization_deadline"]
        self.assertIsNotNone(deadline)
        self.assertGreaterEqual(deadline, before + timedelta(minutes=59))
        self.assertLessEqual(deadline, datetime.now(UTC) + timedelta(hours=1))
        self.assertEqual(
            captured["security_policy"].maximum_authorization_lifetime,
            timedelta(hours=1),
        )


if __name__ == "__main__":
    unittest.main()

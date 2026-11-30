"""Cache-independent checks of the pinned 1.3.1 fixture support.

No network, no 1.3.1 execution. The real legacy projects are exercised by
tests/e2e/test_legacy_131_projects.py, which fails (never skips) without the
pinned cache.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    observe_project_layout,
)
from tests.support import legacy_131_projects as legacy


def _tree(root: Path) -> dict[str, tuple[int, bytes | None]]:
    return {
        path.relative_to(root).as_posix(): (
            path.lstat().st_mode,
            path.read_bytes() if path.is_file() else None,
        )
        for path in sorted(root.rglob("*"))
    }


class PinnedCacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_pin_is_the_published_release_asset_digest(self):
        self.assertEqual(legacy.WHEEL_NAME, "literate_ai-1.3.1-py3-none-any.whl")
        self.assertEqual(
            legacy.WHEEL_SHA256,
            "4b075b0b7727a11785a59359ccc3fc2de327baad46ec45350faeb66ddfc14c15",
        )
        self.assertEqual(
            legacy.FRAMEWORK_COMMIT, "87506c804210c46835723e11d1ca1c6cae0f496c"
        )

    def test_absent_cache_is_a_typed_failure_not_a_skip(self):
        cache = self.root / "absent"
        reason = legacy.cache_unavailable_reason(cache)
        self.assertIn("missing", reason)
        with self.assertRaises(legacy.LegacyCacheUnavailable):
            legacy.verify_cache(cache)
        with self.assertRaises(legacy.LegacyCacheUnavailable):
            legacy.Legacy131Environment(self.root / "work", cache)
        self.assertFalse((self.root / "work").exists())

    def test_mismatched_wheel_hash_refuses_before_any_install(self):
        cache = self.root / "cache"
        legacy.wheelhouse_directory(cache).mkdir(parents=True)
        (cache / legacy.MIRROR_NAME).mkdir()
        forged = b"not the published wheel"
        (cache / legacy.WHEEL_NAME).write_bytes(forged)
        with self.assertRaises(legacy.LegacyFixtureError) as refused:
            legacy.Legacy131Environment(self.root / "work", cache)
        self.assertNotIsInstance(refused.exception, legacy.LegacyCacheUnavailable)
        self.assertIn(hashlib.sha256(forged).hexdigest(), str(refused.exception))
        self.assertIn(legacy.WHEEL_SHA256, str(refused.exception))
        self.assertFalse((self.root / "work").exists())


class FrameworkSelfAuthoringExclusionTests(unittest.TestCase):
    """The framework's own authoring checkout is never a derived project.

    A typed ``state: not-derived`` result belongs to the update layout composer,
    which is still pending. Until then the existing read-only observer must
    refuse the checkout for missing initialization provenance, writing nothing.
    """

    def test_framework_shaped_checkout_is_not_derived_for_layout_observation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = legacy.framework_self_authoring_checkout(Path(temporary) / "fw")
            self.assertTrue((root / ".literate/repository-lineage.json").is_file())
            self.assertTrue((root / ".literate/repository-parent.json").is_file())
            self.assertFalse((root / ".literate/initialization-origin.json").exists())
            self.assertFalse((root / ".literate/initialization-baseline.json").exists())
            manifest = json.loads((root / "literate.project.json").read_text())
            self.assertNotIn("framework_directory", manifest)
            self.assertFalse((root / "litai").exists())
            before = _tree(root)
            with self.assertRaises(ProjectLayoutPlanError) as refused:
                observe_project_layout(root)
            self.assertEqual(
                refused.exception.code, "project.layout.provenance_missing"
            )
            self.assertEqual(_tree(root), before)


if __name__ == "__main__":
    unittest.main()

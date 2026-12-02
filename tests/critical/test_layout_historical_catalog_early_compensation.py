"""§7.3 historical compatibility: catalog ladder V.

Failure after the catalog or framework owner.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import os
import unittest

from tests.critical.test_layout_historical_recovery import (
    _CatalogProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class ProtectedCatalogEarlyCompensationTests(_CatalogProtectedRootFixture):
    """Item 2 (focused): a failure injected AFTER the catalog or the
    framework owner compensates every applied owner back to the legacy
    root with Q untouched."""

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_catalog_compensates(self):
        self._fail_after("catalog")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_framework_compensates(self):
        self._fail_after("framework")


if __name__ == "__main__":
    unittest.main()

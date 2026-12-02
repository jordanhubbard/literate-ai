"""§7.3 historical compatibility: catalog ladder V.

Failure after the finalization owner.

One catalog compensation case per module: each case is a full-V journey
costing hours of CPU, and the runner's worker deadline is per module, so
each case is scheduled (and budgeted) as its own module. The class and
method names are unchanged.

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


class ProtectedCatalogLateCompensationTests(_CatalogProtectedRootFixture):
    """Item 2 (focused): a failure injected AFTER the renewal or the
    finalization owner compensates every applied owner back to the
    legacy root with Q untouched."""

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_finalization_compensates(self):
        self._fail_after("finalization")


if __name__ == "__main__":
    unittest.main()

"""Native Windows cells for the chained layout writers (PROJECT-LAYOUT-001 S4).

Each class reuses an existing owner test's real fixture and exact assertions,
unchanged, and runs ONLY on Windows. On POSIX every test here is reported as
skipped with that reason; a skip is not a pass. The POSIX originals keep running
in their own modules. Selected cells:

* metadata owner apply + repeated recovery (root, no imports);
* framework transaction round trip and per-move interruption recovery;
* catalog successor close + recover of original inodes;
* recorded source-control close/restart/restore;
* framework source closure;
* component source-namespace retirement, restoration and interruption.
"""

from __future__ import annotations

import os
import unittest

from tests.critical import test_catalog_successor_membership as successor
from tests.critical import test_component_namespace_closing as closing
from tests.critical import test_layout_migration_without_imports as metadata
from tests.critical import test_project_layout_framework_source_closure_controls as fsc
from tests.critical import test_project_layout_framework_transaction as framework
from tests.critical import test_project_layout_recorded_source_controls as controls

_REASON = "native Windows layout writer cell (requires a Windows host)"


def _native_variant(original: type, names: tuple[str, ...]) -> type:
    """Copy the original fixture and the named tests, minus POSIX-only skips."""
    attributes = {
        key: value
        for key, value in vars(original).items()
        if not key.startswith("test_")
        and key not in {"__dict__", "__weakref__", "__unittest_skip__"}
        and key != "__unittest_skip_why__"
    }
    for name in names:
        function = vars(original)[name]
        attributes[name] = getattr(function, "__wrapped__", function)
    name = "Windows" + original.__name__
    attributes.update(__module__=__name__, __qualname__=name)
    variant = type(name, original.__bases__, attributes)
    return unittest.skipUnless(os.name == "nt", _REASON)(variant)


WindowsMetadataOwner = _native_variant(
    metadata.LayoutMigrationWithoutImportsTests,
    ("test_root_metadata_apply_and_repeated_recovery_preserve_absence",),
)
WindowsFrameworkTransaction = _native_variant(
    framework.FrameworkTransactionTests
    if hasattr(framework, "FrameworkTransactionTests")
    else next(
        value
        for value in vars(framework).values()
        if isinstance(value, type)
        and issubclass(value, unittest.TestCase)
        and "test_interrupt_after_each_payload_move_has_exact_recovery" in vars(value)
    ),
    (
        "test_real_transformed_bootstrap_and_creations_roundtrip_exact_originals",
        "test_interrupt_after_each_payload_move_has_exact_recovery",
    ),
)
WindowsCatalogSuccessor = _native_variant(
    next(
        value
        for value in vars(successor).values()
        if isinstance(value, type)
        and issubclass(value, unittest.TestCase)
        and "test_exact_framework_sibling_closes_then_recovers_original_inodes"
        in vars(value)
    ),
    ("test_exact_framework_sibling_closes_then_recovers_original_inodes",),
)
WindowsRecordedSourceControls = _native_variant(
    controls.RecordedSourceControlTests,
    ("test_actual_controls_close_restart_and_restore_without_app_directory_move",),
)
WindowsFrameworkSourceClosure = _native_variant(
    fsc.FrameworkSourceClosureControls,
    ("test_actual_empty_producer_inventory_needs_no_invented_target",),
)
WindowsSourceNamespaceClosing = _native_variant(
    closing.SourceNamespaceClosingTests,
    (
        "test_retirement_preserves_locked_inodes_and_normal_store_is_not_retargeted",
        "test_restore_original_directory_precedes_normal_source_fences_and_repeats",
        "test_interruption_after_rename_restores_exact_coordination_before_fences",
    ),
)

del metadata, framework, successor, controls, fsc, closing

if __name__ == "__main__":
    unittest.main()

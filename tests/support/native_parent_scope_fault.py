"""Fault injection BELOW the pinned native ``_parent_scope`` (int20, groups A/C).

``project_layout_continuation._parent_scope`` is an ORIGINAL delegate pinned by
the catalog finalizer (``catalog_finalization._bindings``) and the framework
producer renewal (``framework_renewal._bindings``); replacing it is (correctly)
refused as a changed delegate. This seam never replaces it. On POSIX the pinned
``_parent_scope`` holds no namespace owner (``hold_migration_namespaces``
yields ``None``) and evaluates the module-global ``nullcontext()`` in its own
frame; the hook replaces only that global and acts ONLY when its caller frame
runs the exact original ``_parent_scope`` code object (identity binding), with
the pinned function itself still installed. Every other ``nullcontext()`` use
passes straight through. Where ``_parent_scope`` holds a real namespace owner
(Windows) the hook is never reached, so callers MUST assert the recorded hits
rather than treating a silent run as a crash."""

from __future__ import annotations

import sys
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_continuation as native


@contextmanager
def parent_scope_fault(check):
    """Call ``check(namespace, parent)`` at each original ``_parent_scope`` call
    before its scope is entered (``check`` may raise: the fault). Yields the
    list of parents the original ``_parent_scope`` reached under the hook."""
    scope = native._parent_scope
    code = scope.__code__
    real = native.nullcontext
    reached = []

    def hooked(*args, **kwargs):
        frame = sys._getframe(1)
        if frame.f_code is code and not args and not kwargs:
            if native._parent_scope is not scope:
                raise AssertionError("pinned native _parent_scope was replaced")
            namespace, parent = frame.f_locals["namespace"], frame.f_locals["parent"]
            del frame
            reached.append(Path(parent))
            check(namespace, Path(parent))
        return real(*args, **kwargs)

    try:
        with patch.object(native, "nullcontext", hooked):
            yield reached
    finally:
        # Checked on the fault path too (the injected exception propagates).
        if native._parent_scope is not scope or native.nullcontext is not real:
            raise AssertionError("native _parent_scope seam was not restored")

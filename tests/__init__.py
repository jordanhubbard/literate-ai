"""Literate-AI test suite."""

from __future__ import annotations

import os
import tempfile
from tempfile import TemporaryDirectory

# Project paths must be direct and unredirected. macOS reaches its temporary
# directory through the /var -> /private/var link, so give tests (and the
# processes they start) the resolved directory once instead of per test.
_RESOLVED_TEMPORARY = os.path.realpath(tempfile.gettempdir())
if _RESOLVED_TEMPORARY != tempfile.gettempdir():
    tempfile.tempdir = _RESOLVED_TEMPORARY
    os.environ["TMPDIR"] = _RESOLVED_TEMPORARY

# Mutagenic CLI verbs fan-out through the operator MCP catalog. Isolate that
# catalog so unittest and pytest never spawn user-configured MCPs or write
# skip lines onto stderr that CLI tests treat as failure.
_ISOLATED_OPERATOR_CONFIG = TemporaryDirectory(prefix="litai-test-config-")
os.environ.setdefault("LITAI_CONFIG_DIR", _ISOLATED_OPERATOR_CONFIG.name)
os.environ.setdefault("LITAI_MCP_TRANSPORT", "off")

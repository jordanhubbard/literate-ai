"""Content observation live reads: safe open and exact bounded I/O.

Counters (Codex, content-observation FIFO counter): the REAL
``PredecessorUpdateObservation._live_read`` helper on a modelled observation
object (only the attributes the helper reads), with OS interposition:

- a regular file substituted by a FIFO immediately at ``os.open`` refuses
  typed and never blocks the opener (the opener runs in a child process so a
  regression is bounded by the TEST's deadline, never by production);
- a file growing during the read refuses typed after exactly one one-byte
  growth probe; no read(2) request exceeds the remaining observed size.

Evidence: CURRENT source, helper scope; not a full update; not native.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_content_observation as observation
from literate_ai.adapters.project_updates import ProjectUpdateError

_CHILD = r"""
import json, os, sys
from pathlib import Path
from unittest.mock import patch
from literate_ai.adapters import project_layout_content_observation as m
root = Path(sys.argv[1]); leaf = root / "input.md"
reader = object.__new__(m.PredecessorUpdateObservation)
reader.root = root; reader._charged = set(); reader._live = {}
real = os.open; swapped = []
def opening(path, flags, *args, **kwargs):
    if Path(path) == leaf and not swapped:
        leaf.unlink(); os.mkfifo(leaf); swapped.append(flags)
    return real(path, flags, *args, **kwargs)
try:
    with patch.object(os, "open", opening):
        value = reader._live_read("input.md")
    print(json.dumps({"returned": len(value), "swapped": bool(swapped)}))
except Exception as exc:
    print(json.dumps({"type": type(exc).__name__, "code": getattr(exc, "code", None),
                      "swapped": bool(swapped),
                      "nonblock": bool(swapped and swapped[0] & os.O_NONBLOCK)}))
"""


def _reader(root):
    reader = object.__new__(observation.PredecessorUpdateObservation)
    reader.root = root
    reader._charged = set()
    reader._live = {}
    return reader


@unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO substitution")
class LiveReadSafeOpenTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "input.md").write_bytes(b"x" * 100)

    def test_fifo_substituted_at_open_refuses_without_blocking(self):
        environment = dict(os.environ)
        repository = Path(__file__).resolve().parents[2]
        environment["PYTHONPATH"] = os.pathsep.join(
            (str(repository / "src"), str(repository))
        )
        process = subprocess.Popen(
            [sys.executable, "-c", _CHILD, str(self.root)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
        )
        try:
            # The TEST's bound on a regression; production has no deadline.
            out, err = process.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            self.fail("the live read blocked on a substituted FIFO")
        self.assertEqual(process.returncode, 0, err)
        value = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(
            value,
            {
                "type": "ProjectUpdateError",
                "code": "project.update_local_changed",
                "swapped": True,
                "nonblock": True,
            },
            err,
        )
        # The substituted FIFO is left in place (never removed or replaced).
        self.assertTrue(os.path.exists(self.root / "input.md"))
        import stat

        self.assertTrue(stat.S_ISFIFO((self.root / "input.md").lstat().st_mode))

    def test_growth_during_the_read_refuses_after_one_probe(self):
        leaf = self.root / "input.md"
        real_read, real_fdopen = os.read, os.fdopen
        requests = []

        def reading(descriptor, size):
            requests.append(size)
            data = real_read(descriptor, size)
            if len(requests) == 1:
                with open(leaf, "ab") as stream:  # same inode grows
                    stream.write(b"grown")
            return data

        def no_fdopen(*_args, **_kwargs):
            raise AssertionError("buffered fdopen is forbidden in the live read")

        with patch.object(os, "read", reading), patch.object(os, "fdopen", no_fdopen):
            with self.assertRaises(ProjectUpdateError) as raised:
                _reader(self.root)._live_read("input.md")
        self.assertEqual(raised.exception.code, "project.update_local_changed")
        # Exact requests: the observed size, then ONE one-byte growth probe.
        self.assertEqual(requests, [100, 1])

    def test_unchanged_file_reads_exactly(self):
        real_read = os.read
        requests = []

        def reading(descriptor, size):
            requests.append(size)
            return real_read(descriptor, size)

        with patch.object(os, "read", reading):
            value = _reader(self.root)._live_read("input.md")
        self.assertEqual(value, b"x" * 100)
        self.assertEqual(requests, [100, 1])


    def test_growth_right_after_the_opened_fstat_refuses_after_one_probe(self):
        """Codex's growth timing: the file grows immediately after the REAL
        opened-descriptor fstat returns; no request exceeds the observed
        size, then exactly one one-byte probe."""
        leaf = self.root / "input.md"
        real_fstat, real_read = os.fstat, os.read
        requests, grown = [], []

        def fstat(descriptor):
            value = real_fstat(descriptor)
            if not grown:
                grown.append(True)
                with open(leaf, "ab") as stream:
                    stream.write(b"y" * 65536)
            return value

        def reading(descriptor, size):
            requests.append(size)
            return real_read(descriptor, size)

        with patch.object(os, "fstat", fstat), patch.object(os, "read", reading):
            with self.assertRaises(ProjectUpdateError) as raised:
                _reader(self.root)._live_read("input.md")
        self.assertTrue(grown)
        self.assertEqual(raised.exception.code, "project.update_local_changed")
        self.assertEqual(requests, [100, 1])


class LiveReadSharedLedgerTests(unittest.TestCase):
    """The content reader charges the operation's SHARED G3 ledger
    (``framework_read_budget``) before the I/O; an exhausted ledger refuses
    before the reader records or opens the node."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "input.md").write_bytes(b"x" * 10)

    def test_read_is_charged_to_the_active_ledger(self):
        from literate_ai.adapters.project_layout_framework_observation import (
            framework_read_budget,
        )

        with framework_read_budget() as state:
            reader = _reader(self.root)
            reader._live_read("input.md")
            reader._live_read("input.md")
            self.assertIn((str(self.root), "input.md"), state["charged"])
            self.assertEqual(len(state["charged"]), 1)

    def test_exhausted_ledger_refuses_before_the_open(self):
        from literate_ai.adapters import project_layout_framework_observation as fo
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )

        opened = []
        real_open = os.open

        def opening(path, *args, **kwargs):
            opened.append(path)
            return real_open(path, *args, **kwargs)

        with fo.framework_read_budget() as state:
            state["charged"].update(("other", str(i)) for i in range(fo._MAX_ENTRIES))
            state["exhausted"].append("modelled exhaustion")
            reader = _reader(self.root)
            with patch.object(os, "open", opening):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    reader._live_read("input.md")
        self.assertEqual(
            raised.exception.code, "project.layout.reference_consumers_unresolved"
        )
        self.assertEqual(opened, [])
        self.assertEqual(reader._charged, set())

    def test_content_planning_runs_inside_the_shared_ledger(self):
        from literate_ai.adapters import project_layout_framework_observation as fo
        from literate_ai.adapters.project_layout_content_step import content_step

        seen = []
        step = content_step()

        def probe(root, decisions, planned):
            seen.append(fo._OPERATION.get())
            return "planned"

        with patch.object(type(step), "_plan_after", lambda self, *a: probe(*a)):
            self.assertEqual(step.plan_after(self.root, {}, ()), "planned")
        self.assertIsNotNone(seen[0])
        self.assertIsNone(fo._OPERATION.get())


if __name__ == "__main__":
    unittest.main()

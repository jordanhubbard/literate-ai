"""Local file stalls cannot strand alignment or prepare worker destinations."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.adapters import alignment_file_source as sources
from literate_ai.adapters.worker_alignment import (
    AlignedFile,
    UserAlignment,
    WorkerAligner,
    WorkerAlignmentError,
    WorkerTemplate,
)
from literate_ai.contracts import (
    ExecutionRequirements,
    ExecutionWorker,
    ExecutionWorkerKind,
)


def worker():
    return ExecutionWorker(
        worker_id="source-fixture",
        kind=ExecutionWorkerKind.SSH,
        endpoint="user@worker.invalid",
        workspace="~/work",
        transport="ssh",
        requirements=ExecutionRequirements(os_family="linux"),
    )


def aligner(root, source):
    return WorkerAligner(
        WorkerTemplate({}),
        UserAlignment((AlignedFile(source, "~/.config/provider", True, ("linux",)),)),
        coding_cli=None,
        model=None,
        cwd=root,
    )


class WorkerAlignmentSourceTests(unittest.TestCase):
    def test_private_capture_retains_original_bytes_and_is_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "operator-file"
            original = b"private-fixture-value\n"
            source.write_bytes(original)
            with sources.capture_alignment_source(source) as (captured, digest):
                self.assertNotEqual(captured, source)
                self.assertEqual(captured.read_bytes(), original)
                self.assertEqual(digest, hashlib.sha256(original).hexdigest())
                if os.name == "posix":
                    self.assertEqual(captured.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(captured.parent.stat().st_mode & 0o777, 0o700)
                source.write_bytes(b"later operator revision")
                self.assertEqual(captured.read_bytes(), original)
            self.assertFalse(captured.parent.exists())
            self.assertEqual(source.read_bytes(), b"later operator revision")

    def test_missing_directory_and_oversized_sources_refuse_without_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            large = root / "large"
            with large.open("wb") as stream:
                stream.truncate(sources.MAX_SOURCE_BYTES + 1)
            # Windows can reject directory open before fstat; both are refusals.
            for source, codes in (
                (root / "missing", {"source-missing"}),
                (root, {"source-not-regular", "source-unreadable"}),
                (large, {"source-too-large"}),
            ):
                with self.subTest(source=source.name):
                    with self.assertRaises(sources.AlignmentSourceError) as caught:
                        with sources.capture_alignment_source(source):
                            self.fail("invalid source yielded a capture")
                    self.assertIn(caught.exception.code, codes)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "native FIFO support")
    def test_fifo_without_writer_refuses_instead_of_waiting_for_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source-pipe"
            os.mkfifo(source)
            with self.assertRaises(sources.AlignmentSourceError) as caught:
                with sources.capture_alignment_source(source):
                    self.fail("a pipe cannot be an alignment file")
            self.assertEqual(caught.exception.code, "source-not-regular")

    @unittest.skipUnless(os.name == "posix", "native process absence observation")
    def test_stalled_reader_has_deadline_cleanup_and_no_secret_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pid_file = root / "reader-pid"
            code = (
                "import os,pathlib,sys,time;"
                f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()));"
                "print('private-fixture-value',file=sys.stderr,flush=True);"
                "time.sleep(30)"
            )
            # Only tighten the production deadline. A real child waits, and the
            # ordinary bounded process owner must retire it before returning.
            with (
                patch.object(sources, "_CAPTURE", code),
                patch.object(sources, "SOURCE_TIMEOUT_SECONDS", 1),
                self.assertRaises(sources.AlignmentSourceError) as caught,
            ):
                with sources.capture_alignment_source(root / "unused"):
                    self.fail("stalled child yielded a capture")
            self.assertEqual(caught.exception.code, "source-timeout")
            self.assertNotIn("private-fixture-value", str(caught.exception))
            pid = int(pid_file.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_inspection_reports_source_failure_without_alignment_or_sync(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inspector = aligner(root, root / "absent")
            observed = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            with (
                patch.object(inspector, "_run", return_value=observed),
                patch.object(inspector, "_sync_file") as synchronize,
            ):
                result = inspector.align((worker(),), apply=True)
            self.assertFalse(result["aligned"])
            self.assertEqual(
                result["workers"][0]["findings"][0]["state"], "source-missing"
            )
            synchronize.assert_not_called()

    def test_sync_capture_failure_precedes_destination_preparation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            inspector = aligner(root, root / "absent")
            with (
                patch.object(inspector, "_run") as execute,
                self.assertRaises(WorkerAlignmentError) as caught,
            ):
                inspector._sync_file(worker(), inspector.user.files[0], "fixture")
            self.assertEqual(
                caught.exception.code, "worker_alignment.source_unavailable"
            )
            execute.assert_not_called()

    def test_sync_upload_uses_capture_when_original_changes_during_prepare(self):
        from literate_ai.adapters.remote_transport import RemoteWorkerTransport

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "operator-file"
            source.write_bytes(b"original-fixture")
            inspector = aligner(root, source)
            observed = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
            uploaded = []

            def execute(*_args):
                source.write_bytes(b"later-fixture")
                return observed

            def upload(_transport, selected, *_args, **_kwargs):
                self.assertNotEqual(selected, source)
                self.assertEqual(selected.read_bytes(), b"original-fixture")
                uploaded.append(selected)
                return observed

            with (
                patch.object(inspector, "_run", side_effect=execute),
                patch.object(RemoteWorkerTransport, "upload", upload),
            ):
                inspector._sync_file(worker(), inspector.user.files[0], "fixture")
            self.assertEqual(len(uploaded), 1)
            self.assertFalse(uploaded[0].parent.exists())
            self.assertEqual(source.read_bytes(), b"later-fixture")


_IDENTITY_FIELDS = (
    "st_dev",
    "st_ino",
    "st_mode",
    "st_size",
    "st_mtime_ns",
    "st_ctime_ns",
)


def _prelude(body: str) -> str:
    """Prefix the real capture child with a labelled test-only os patch."""

    return "import os\n" + body + "\n" + sources._CAPTURE


class AlignmentCaptureIdentityTests(unittest.TestCase):
    """The capture child refuses real change and tolerates path-stat skew."""

    def capture_code(self, source: Path, prelude: str) -> str:
        with patch.object(sources, "_CAPTURE", _prelude(prelude)):
            try:
                with sources.capture_alignment_source(source) as (captured, digest):
                    self.assertEqual(captured.read_bytes(), b"original-fixture")
                    self.assertEqual(
                        digest, hashlib.sha256(b"original-fixture").hexdigest()
                    )
                    return "captured"
            except sources.AlignmentSourceError as exc:
                return exc.code

    def test_simulated_stale_path_stat_does_not_refuse_unchanged_file(self):
        # ASSUMED WINDOWS BEHAVIOUR, simulated on any host: os.stat(path) may
        # report metadata that differs from the open descriptor's fstat for an
        # unchanged file. This is the unconfirmed hypothesis behind the
        # intermittent Windows 3.12 source-changed refusal in CI run 46334601426;
        # the Windows diagnostic below records the real observation.
        stale = (
            "_real_stat = os.stat\n"
            "class _Stale:\n"
            "    def __init__(self, value):\n"
            "        self._value = value\n"
            "    def __getattr__(self, name):\n"
            "        value = getattr(self._value, name)\n"
            "        return value + 1 if name == 'st_mtime_ns' else value\n"
            "os.stat = lambda *a, **k: _Stale(_real_stat(*a, **k))\n"
        )
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "operator-file"
            source.write_bytes(b"original-fixture")
            self.assertEqual(self.capture_code(source, stale), "captured")

    def test_change_during_capture_still_refuses(self):
        # The descriptor's second fstat is the point after every byte was read;
        # the test-only hook mutates the original source exactly there.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = root / "selected"
            source = parent / "operator-file"
            replacement = root / "replacement"
            moved = root / "moved"
            for name, mutation in (
                ("in-place-append", f"open({str(source)!r}, 'ab').write(b'-later')"),
                ("same-size-rewrite", f"open({str(source)!r}, 'r+b').write(b'O')"),
                ("path-replaced", f"os.replace({str(replacement)!r}, {str(source)!r})"),
                # The original file's own metadata is untouched here, so only the
                # comparison with the path's current file can observe the swap.
                (
                    "parent-swapped",
                    f"os.rename({str(parent)!r}, {str(moved)!r}); "
                    f"os.mkdir({str(parent)!r}); "
                    f"os.replace({str(replacement)!r}, {str(source)!r})",
                ),
            ):
                with self.subTest(mutation=name):
                    shutil.rmtree(parent, ignore_errors=True)
                    shutil.rmtree(moved, ignore_errors=True)
                    parent.mkdir()
                    source.write_bytes(b"original-fixture")
                    replacement.write_bytes(b"original-fixture")
                    # Same-size rewrite needs a distinguishable timestamp even on
                    # coarse-clock filesystems.
                    os.utime(source, ns=(1_000_000_000, 1_000_000_000))
                    hook = (
                        "_real_fstat = os.fstat\n"
                        "_calls = []\n"
                        "def _fstat(fd):\n"
                        "    _calls.append(fd)\n"
                        "    if len(_calls) == 2:\n"
                        f"        {mutation}\n"
                        "    return _real_fstat(fd)\n"
                        "os.fstat = _fstat\n"
                    )
                    expected = {"source-changed"}
                    if os.name == "nt" and name in ("path-replaced", "parent-swapped"):
                        # Windows refuses to rename over or above a file this child
                        # holds open without delete sharing; the hook's OSError then
                        # surfaces as a fail-closed unreadable source.
                        expected.add("source-unreadable")
                    self.assertIn(self.capture_code(source, hook), expected)

    def test_unchanged_fixture_identity_diagnostic(self):
        # Diagnostic for the real Windows 3.12 cell. It observes only a private
        # fixture written here, never an operator source, and records only
        # counts of differing stat field names plus maximum absolute deltas for
        # size and timestamps. On Windows the summary is emitted as a
        # RuntimeWarning so the CI log carries it; the real capture owner must
        # still accept the unchanged fixture every time.
        rounds = 25
        divergence = {}
        deltas = {}
        codes = {}
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "diagnostic-fixture"

            def compare(label, left, right):
                for field in _IDENTITY_FIELDS:
                    a, b = getattr(left, field), getattr(right, field)
                    if a != b:
                        key = f"{label}:{field}"
                        divergence[key] = divergence.get(key, 0) + 1
                        if field in ("st_size", "st_mtime_ns", "st_ctime_ns"):
                            deltas[key] = max(deltas.get(key, 0), abs(a - b))

            for index in range(rounds):
                source.write_bytes(b"original-fixture")
                flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
                with os.fdopen(os.open(source, flags), "rb", buffering=0) as reader:
                    before = os.fstat(reader.fileno())
                    reader.read()
                    after = os.fstat(reader.fileno())
                    path_stat = os.stat(source)
                    with os.fdopen(os.open(source, flags), "rb", buffering=0) as again:
                        reopened = os.fstat(again.fileno())
                compare("fstat-before/fstat-after", before, after)
                compare("fstat-after/path-stat", after, path_stat)
                compare("fstat-after/reopened-fstat", after, reopened)
                if index % 5 == 0:
                    source.write_bytes(b"original-fixture")
                    try:
                        with sources.capture_alignment_source(source):
                            code = "captured"
                    except sources.AlignmentSourceError as exc:
                        code = exc.code
                    codes[code] = codes.get(code, 0) + 1
        summary = {
            "schema": "litai-test/alignment-capture-identity-diagnostic@1",
            "python": sys.version.split()[0],
            "os_name": os.name,
            "rounds": rounds,
            "divergence": dict(sorted(divergence.items())),
            "max_abs_delta": dict(sorted(deltas.items())),
            "owner_capture": dict(sorted(codes.items())),
        }
        if os.name == "nt":
            warnings.warn(
                "alignment capture identity diagnostic "
                + json.dumps(summary, sort_keys=True),
                RuntimeWarning,
                stacklevel=1,
            )
        self.assertEqual(codes, {"captured": 5}, json.dumps(summary, sort_keys=True))

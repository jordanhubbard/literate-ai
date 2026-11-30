"""The minted record reaches the runner host's custodian slot, and leaves it.

A stub SSH runner hands each request to the REAL receiver (as the forced command
would, through ``SSH_ORIGINAL_COMMAND``) over a local custodian directory. No
host, account, key or runner is involved.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import release_runner_minting as minting
from literate_ai.adapters import release_runner_record_delivery as delivery
from literate_ai.adapters.release_runner_admission import MintedRunner
from literate_ai.adapters.release_runner_minting import minted_runner, runner_api
from literate_ai.adapters.ssh_transport import SshProcessResult, SshTransportError
from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)
from tests.critical.test_release_runner_minting import CONFIG, HEAD, REQUEST, TOKEN
from tests.support.fake_github_api import FakeGitHub

ENDPOINT = "litai-mint@runner-host"


def record(name="litai-e4-901-linux-0123456789abcdef", runner_id="4242"):
    return MintedRunner(
        repository="jordanhubbard/literate-ai",
        runner_id=runner_id,
        runner_name=name,
        run_id="901",
        run_attempt="1",
        api_head_sha=HEAD,
        api_head_ref="refs/heads/main",
        execution_sha=HEAD,
        execution_ref="refs/heads/main",
        event="push",
        workflow_path=".github/workflows/ci.yml",
        workflow_blob="b" * 40,
        job_name="release-gate / linux",
    )


class StubCustodian:
    """Runs the real receiver for each SSH argv, like the forced command."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.argv: list[tuple[str, ...]] = []
        self.fail: dict[str, str] = {}  # verb -> "before" | "after"

    def run(self, argv, *, cwd, timeout_seconds):
        self.argv.append(argv)
        request = argv[-1]
        verb = request.split(" ", 1)[0]
        mode = self.fail.get(verb)
        if mode == "before":
            raise SshTransportError("execution.ssh_unavailable", "connect failed")
        if mode == "garble":
            return SshProcessResult(0, b"ok\n", b"")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = delivery.main(
                ["--directory", str(self.directory)],
                {"SSH_ORIGINAL_COMMAND": request},
            )
        if mode == "after":
            raise SshTransportError("execution.ssh_timed_out", "no answer")
        if mode in ("crlf", "crcrlf", "prefixed"):
            # A Windows Python receiver prints CRLF line endings.
            line = out.getvalue().removesuffix("\n")
            ending = {"crlf": "\r\n", "crcrlf": "\r\r\n", "prefixed": "\r\n"}[mode]
            if mode == "prefixed":
                line = "noise " + line
            return SshProcessResult(status, (line + ending).encode(), b"")
        return SshProcessResult(status, out.getvalue().encode(), b"")


class RecordDeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = FakeGitHub()
        cls.addClassCleanup(cls.api.close)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.custodian = self.base / "minted"
        self.custodian.mkdir(mode=0o700)
        os.chmod(self.custodian, 0o700)
        self.slot = self.custodian / delivery.SLOT
        self.stub = StubCustodian(self.custodian)
        self.sink = delivery.SshRecordSink(ENDPOINT, cwd=self.base, runner=self.stub)
        self.api.state.update(
            public=True,
            run={
                "id": 901,
                "run_attempt": 1,
                "head_sha": HEAD,
                "event": "push",
                "path": ".github/workflows/ci.yml",
                "head_branch": "main",
                "status": "queued",
            },
            jobs=[],
            runners={},
            jit_requests=[],
            requests=[],
        )
        for key in ("jit_status", "delete_status", "jit_omit"):
            self.api.state.pop(key, None)
        self.addCleanup(self.assert_no_credential_on_the_channel)

    def assert_no_credential_on_the_channel(self):
        for argv in self.stub.argv:
            text = " ".join(argv)
            self.assertNotIn(CONFIG, text)
            self.assertNotIn(TOKEN, text)

    def mint(self):
        client = runner_api(
            REQUEST.repository,
            token=TOKEN,
            api=self.api.origin,
            tls_context=self.api.client_context,
        )
        return minted_runner(
            client, REQUEST, record_sink=self.sink, deliver=lambda config: None
        )

    def test_put_writes_the_custodian_slot_and_remove_takes_exactly_it(self):
        minted = record()
        self.sink.put(minted)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.slot.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.slot.read_text()), minted.to_dict())
        self.assertEqual(
            self.sink.remove("litai-e4-901-linux-ffffffffffffffff"), "foreign"
        )
        self.assertTrue(self.slot.exists())
        self.assertEqual(self.sink.remove(minted.runner_name), "removed")
        self.assertFalse(self.slot.exists())
        self.assertEqual(self.sink.remove(minted.runner_name), "absent")

    def test_one_slot_per_host_refuses_a_second_concurrent_mint(self):
        first = record()
        self.sink.put(first)
        second = record("litai-e4-902-linux-fedcba9876543210", "4343")
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.sink.put(second)
        self.assertEqual(caught.exception.code, "runner.record_exists")
        self.assertEqual(json.loads(self.slot.read_text()), first.to_dict())

    def test_the_minted_runner_delivers_and_retires_exactly_its_own_record(self):
        with self.mint() as minted:
            self.assertEqual(json.loads(self.slot.read_text()), minted.to_dict())
        self.assertFalse(self.slot.exists())
        self.assertEqual(self.api.state["runners"], {})

    def test_a_held_slot_refuses_the_mint_and_keeps_the_other_record(self):
        other = record("litai-e4-900-linux-00000000000000aa", "4000")
        self.sink.put(other)
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            with self.mint():
                self.fail("the body must not run")
        self.assertEqual(caught.exception.code, "runner.record_exists")
        self.assertEqual(json.loads(self.slot.read_text()), other.to_dict())
        self.assertEqual(self.api.state["runners"], {})

    def test_a_transport_failure_after_the_write_is_reconciled_not_lost(self):
        self.stub.fail["put"] = "after"
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            with self.mint():
                self.fail("the body must not run")
        self.assertEqual(caught.exception.code, "runner.record_delivery_unknown")
        self.assertIn(ENDPOINT, str(caught.exception))
        # Teardown removed the slot by exact name, and retired the runner.
        self.assertFalse(self.slot.exists())
        self.assertEqual(self.api.state["runners"], {})

    def test_only_the_exact_receiver_answer_counts(self):
        self.stub.fail["put"] = "garble"
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.sink.put(record())
        self.assertEqual(caught.exception.code, "runner.record_delivery_unknown")
        self.stub.fail["remove"] = "garble"
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.sink.remove(record().runner_name)
        self.assertEqual(caught.exception.code, "runner.record_removal_unknown")

    def test_an_unconfirmed_removal_is_named_for_reconciliation(self):
        self.stub.fail["remove"] = "before"
        failure = RuntimeError("body failed")
        with self.assertRaises(RuntimeError) as caught:
            with self.mint() as minted:
                raise failure
        self.assertIs(caught.exception, failure)
        notes = " ".join(getattr(caught.exception, "__notes__", []))
        self.assertIn(f"minted record of runner {minted.runner_name}", notes)
        self.assertIn(ENDPOINT, notes)
        self.assertTrue(self.slot.exists())

    def test_the_receiver_refuses_everything_else(self):
        payload = delivery._encode(record())
        for name, request in (
            ("verb", f"cat {payload}"),
            ("payload", "put not*base64"),
            ("record", "put " + delivery._encode(record()).replace("e", "f", 3)),
            ("remove name", "remove ../current.json"),
        ):
            with self.subTest(name):
                with self.assertRaises(ReceiptEvidencePipelineError):
                    delivery.receive(request, self.custodian)
        self.assertFalse(self.slot.exists())
        if os.name == "posix":
            delivery.receive(f"put {payload}", self.custodian)
            os.chmod(self.custodian, 0o750)
            for request in (f"put {payload}", f"remove {record().runner_name}"):
                with self.assertRaises(ReceiptEvidencePipelineError):
                    delivery.receive(request, self.custodian)
            self.assertTrue(self.slot.exists())
            os.chmod(self.custodian, 0o700)
            self.slot.unlink()
            self.slot.symlink_to(self.base / "elsewhere")
            with self.assertRaises(ReceiptEvidencePipelineError):
                delivery.receive(f"put {payload}", self.custodian)
            self.assertFalse((self.base / "elsewhere").exists())

    # -- Codex b7e46d264 counters (one control each) -------------------------

    def test_a_stale_concurrent_remove_never_deletes_a_later_mint(self):
        # (1) remove(A) x2 racing a put(B): the stale remove must not unlink B.
        first, later = record(), record("litai-e4-902-linux-fedcba9876543210", "4343")
        minting.write_minted_record(self.slot, first)
        real = minting.MintedRunner.from_dict
        racing: list[threading.Thread] = []

        def second_remove_then_put():
            minting.remove_minted_record(self.slot, first.runner_name)
            minting.write_minted_record(self.slot, later)

        def validated_then_race(value):
            minted = real(value)
            if not racing:
                racing.append(threading.Thread(target=second_remove_then_put))
                racing[0].start()
                racing[0].join(timeout=1.0)  # blocks on the slot lock if held
            return minted

        with mock.patch.object(minting.MintedRunner, "from_dict", validated_then_race):
            minting.remove_minted_record(self.slot, first.runner_name)
        racing[0].join(timeout=10)
        self.assertFalse(racing[0].is_alive())
        self.assertEqual(json.loads(self.slot.read_text()), later.to_dict())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFOs only")
    def test_a_fifo_slot_is_refused_without_blocking(self):
        # (2) a FIFO in the slot: refused promptly as an unknown state.
        os.mkfifo(self.slot, 0o600)
        outcome: list[object] = []

        def remove():
            try:
                outcome.append(
                    minting.remove_minted_record(self.slot, record().runner_name)
                )
            except Exception as exc:  # noqa: BLE001 - recorded for the assertion
                outcome.append(exc)

        worker = threading.Thread(target=remove, daemon=True)
        worker.start()
        worker.join(timeout=5)
        if worker.is_alive():
            # Unblock the reader so the test can finish, then fail.
            descriptor = os.open(self.slot, os.O_WRONLY | os.O_NONBLOCK)
            os.close(descriptor)
            worker.join(timeout=5)
            self.fail("remove blocked on a FIFO slot")
        (result,) = outcome
        self.assertIsInstance(result, ReceiptEvidencePipelineError)
        self.assertEqual(result.code, "runner.record_unknown")
        self.assertTrue(self.slot.exists())

    def test_an_unreadable_own_slot_is_never_reported_cleaned(self):
        # (3) the own slot becomes invalid: no silent success, the slot is kept.
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            with self.mint() as minted:
                self.slot.write_text("{not a record")
        self.assertEqual(caught.exception.code, "runner.retire_failed")
        self.assertIn(
            f"minted record of runner {minted.runner_name}", str(caught.exception)
        )
        self.assertEqual(self.slot.read_text(), "{not a record")
        self.assertEqual(self.api.state["runners"], {})
        self.slot.unlink()

    def test_exactly_one_crlf_terminated_answer_counts(self):
        # (4) a Windows receiver's CRLF answer is the answer; nothing looser.
        self.stub.fail.update(put="crlf", remove="crlf")
        minted = record()
        self.sink.put(minted)
        self.assertEqual(self.sink.remove(minted.runner_name), "removed")
        for mode in ("crcrlf", "prefixed"):
            with self.subTest(mode):
                self.stub.fail["put"] = mode
                with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                    self.sink.put(minted)
                self.assertEqual(
                    caught.exception.code, "runner.record_delivery_unknown"
                )
                self.stub.fail.pop("put")
                self.assertEqual(self.sink.remove(minted.runner_name), "removed")
                self.stub.fail["remove"] = "crlf"

    def test_the_forced_command_answers_one_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = delivery.main(
                ["--directory", str(self.custodian)],
                {"SSH_ORIGINAL_COMMAND": "shell"},
            )
        self.assertEqual(
            (status, out.getvalue()),
            (1, "litai-minted-record refused runner.record_invalid\n"),
        )


if __name__ == "__main__":
    unittest.main()

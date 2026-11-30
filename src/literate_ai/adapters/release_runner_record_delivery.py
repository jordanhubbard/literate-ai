"""Deliver the minted runner record to a runner host's custodian (inactive, D56).

The coordinator mints on its own host, but the admission hook reads the minted
record on the RUNNER host, from a directory the job uid cannot write. This owner
carries the record there and removes it again, over the canonical SSH transport:

* **Receiver** (:func:`receive`, :func:`main`): runs on the runner host as the
  CUSTODIAN uid, as the fixed forced command of the custodian's SSH key
  (``restrict,command="python -I -m
  literate_ai.adapters.release_runner_record_delivery --directory <dir>"``). It
  reads only ``SSH_ORIGINAL_COMMAND``, which is one of:

  - ``put <base64url record>``: the record is validated as a ``MintedRunner``
    and written through the SAME ``write_minted_record`` (0700 directory owned
    by the custodian, 0600 record, exclusive create, no symlink follow). The
    host has ONE slot, ``current.json``: a second concurrent mint is refused
    (``runner.record_exists``).
  - ``remove <runner name>``: removes ``current.json`` only if it is exactly that
    runner's valid record (``removed``/``absent``/``foreign``); an unreadable or
    invalid slot is refused as ``runner.record_unknown``, never reported removed.

  Put and remove of one slot are serialized by the slot lock, so a stale remove
  can never delete a later mint's record. Every answer is exactly one line; the
  sender accepts exactly that line ending in LF or in one CRLF (Windows).

* **Sender** (:class:`SshRecordSink`): the coordinator side, a record sink for
  ``release_runner_minting.minted_runner``. Only a well-formed receiver answer
  counts; a transport failure, a timeout or any other answer after a put means
  the record MAY be on the host, so it is reported as
  ``runner.record_delivery_unknown`` naming the runner and host, and teardown
  then removes the slot by exact name. Nothing is ever silently lost.

The payload is the minted record only: no JIT config, token or other credential
travels on this channel (the record holds none). Nothing here is installed,
configured or run today.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import sys
from pathlib import Path

from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)

from .release_runner_admission import MintedRunner
from .release_runner_minting import (
    MAX_RECORD_BYTES,
    remove_minted_record,
    write_minted_record,
)
from .ssh_transport import (
    BoundedSshProcessRunner,
    SshProcessRunner,
    SshTransportError,
    ssh_arguments,
)

SLOT = "current.json"
ANSWER = "litai-minted-record"
_NAME = re.compile(r"litai-e4-[1-9][0-9]{0,19}-(?:linux|macos|windows)-[0-9a-f]{16}\Z")
_PAYLOAD = re.compile(rf"[A-Za-z0-9_-]{{1,{MAX_RECORD_BYTES * 2}}}={{0,2}}\Z")


def _error(code: str, message: str) -> None:
    raise ReceiptEvidencePipelineError(code, message)


def _encode(minted: MintedRunner) -> str:
    content = json.dumps(minted.to_dict(), sort_keys=True).encode()
    return base64.urlsafe_b64encode(content).decode("ascii")


def _decode(payload: str) -> MintedRunner:
    if not _PAYLOAD.fullmatch(payload):
        _error("runner.record_invalid", "the record payload is not base64url")
    try:
        content = base64.urlsafe_b64decode(payload.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise ReceiptEvidencePipelineError(
            "runner.record_invalid", "the record payload is not base64url"
        ) from exc
    if len(content) > MAX_RECORD_BYTES:
        _error("runner.record_invalid", "the record exceeds its bound")
    try:
        value = json.loads(content)
    except ValueError as exc:
        raise ReceiptEvidencePipelineError(
            "runner.record_invalid", "the record is not JSON"
        ) from exc
    minted = MintedRunner.from_dict(value)
    if not _NAME.fullmatch(minted.runner_name):
        _error("runner.record_invalid", "the record names no minted runner")
    return minted


def _require_custodian_directory(directory: Path) -> Path:
    directory = Path(directory)
    if not directory.is_dir() or directory.is_symlink():
        _error("runner.record_invalid", "the custodian directory must exist")
    if os.name == "posix":
        status = directory.stat()
        if status.st_mode & 0o077 or status.st_uid != os.geteuid():
            _error(
                "runner.record_invalid",
                "the custodian directory must be 0700 and owned by the custodian",
            )
    return directory


def receive(request: str, directory: Path) -> str:
    """Serve one forced-command request as the custodian; return the answer."""

    if not isinstance(request, str) or len(request) > MAX_RECORD_BYTES * 3:
        _error("runner.record_invalid", "the request is not one bounded line")
    slot = _require_custodian_directory(directory) / SLOT
    verb, _, argument = request.partition(" ")
    if verb == "put":
        minted = _decode(argument)
        write_minted_record(slot, minted)
        return f"{ANSWER} stored {minted.runner_name}"
    if verb == "remove":
        if not _NAME.fullmatch(argument):
            _error("runner.record_invalid", "remove names no minted runner")
        return f"{ANSWER} {remove_minted_record(slot, argument)} {argument}"
    _error("runner.record_invalid", "the receiver serves only put and remove")
    raise AssertionError("unreachable")


def main(arguments=None, environ=None) -> int:
    """The custodian's forced command: one request, one answer line."""

    import argparse

    parser = argparse.ArgumentParser(description="minted-record receiver")
    parser.add_argument("--directory", required=True)
    args = parser.parse_args(arguments)
    environ = os.environ if environ is None else environ
    try:
        answer = receive(environ.get("SSH_ORIGINAL_COMMAND", ""), args.directory)
    except (ReceiptEvidencePipelineError, OSError, RuntimeError) as exc:
        code = getattr(exc, "code", None) or "runner.record_io"
        print(f"{ANSWER} refused {code}")
        return 1
    print(answer)
    return 0


def _one_line(answer: str, expected: str) -> bool:
    """Exactly ``expected`` and one line ending: LF, or one CRLF (Windows)."""

    return answer in (f"{expected}\n", f"{expected}\r\n")


class SshRecordSink:
    """Put and remove one host's minted record through its custodian receiver."""

    def __init__(
        self,
        endpoint: str,
        *,
        cwd: Path,
        transport: str = "ssh",
        runner: SshProcessRunner | None = None,
        timeout_seconds: float = 60,
    ) -> None:
        self.endpoint = endpoint
        self._cwd = Path(cwd)
        self._transport = transport
        self._runner = runner or BoundedSshProcessRunner()
        self._timeout = timeout_seconds

    def __str__(self) -> str:
        return f"ssh {self.endpoint}"

    def _call(self, request: str) -> tuple[int, str]:
        # The forced command ignores the requested program; the request is
        # delivered as SSH_ORIGINAL_COMMAND. No login shell is involved.
        argv = ssh_arguments(
            self.endpoint,
            request,
            self._timeout,
            transport=self._transport,
            login_shell=False,
        )
        result = self._runner.run(argv, cwd=self._cwd, timeout_seconds=self._timeout)
        return result.returncode, result.stdout.decode("utf-8", errors="replace")

    def put(self, minted: MintedRunner) -> None:
        name = minted.runner_name
        try:
            status, answer = self._call(f"put {_encode(minted)}")
        except SshTransportError as exc:
            raise self._unknown("delivery", name) from exc
        if status == 0 and _one_line(answer, f"{ANSWER} stored {name}"):
            return
        if status == 1 and _one_line(answer, f"{ANSWER} refused runner.record_exists"):
            _error("runner.record_exists", f"{self.endpoint} already holds a mint")
        raise self._unknown("delivery", name)

    def remove(self, runner_name: str) -> str:
        try:
            status, answer = self._call(f"remove {runner_name}")
        except SshTransportError as exc:
            raise self._unknown("removal", runner_name) from exc
        for outcome in ("removed", "absent", "foreign"):
            if status == 0 and _one_line(answer, f"{ANSWER} {outcome} {runner_name}"):
                return outcome
        raise self._unknown("removal", runner_name)

    def _unknown(self, what: str, name: str) -> ReceiptEvidencePipelineError:
        return ReceiptEvidencePipelineError(
            f"runner.record_{what}_unknown",
            f"minted record {what} for runner {name} on {self.endpoint} is "
            "unknown; reconcile that host's slot by exact runner name",
        )


__all__ = ["SLOT", "SshRecordSink", "main", "receive"]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

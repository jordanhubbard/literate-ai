"""Run pytest under structured operation/subprocess logging for CI (#57).

litai profile only wraps litai's own rebuild/build/test/generate
subcommands, not an arbitrary pytest invocation, so CI's test step never
produced any timing data -- the structured-log sink diagnostics.py adds is
only opened by litai profile's own implementation. Reuse the same sink and
report machinery directly around pytest so a CI run always has an NDJSON
trace and a literate-ai/profile-report@1 hotspot summary to pull, without
re-running anything.

Usage: python scripts/profile_pytest.py [--failure-log=PATH] <log-path> <report-path>
    -- <pytest args...>

``--failure-log`` keeps every failed setup/call/teardown report as one flushed
NDJSON record the moment pytest reports it.  The CI JUnit file is only written
at session finish; when that late write fails (Windows ``OSError: [Errno 22]``
in ``junitxml.pytest_sessionfinish``) the terminal summary never prints, so the
original assertion text would otherwise be lost.  The coordinator alone owns
the file: pytest-xdist forwards worker reports to the controller's
``pytest_runtest_logreport``, and ``pytest.main(plugins=...)`` objects are not
registered in worker processes, so workers never write it.  The file is size
bounded and a failed diagnostic write never changes pytest's outcome.

Caveat: the structured-log sink is a contextvars.ContextVar in the
coordinating process. pytest-xdist workers (this repo's default
"-n auto --dist=loadfile") run in separate OS processes, so instrumented
operation/subprocess calls made inside a test body executing on a worker
are not captured here -- only whatever happens in the coordinator (test
collection, plugin hooks) is. Still worth running for the CI cases where
that's the interesting part; a complete per-test trace would require
running single-process, trading away xdist's parallelism.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def _bootstrap() -> None:
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))


_bootstrap()

import json  # noqa: E402
from typing import Any, TextIO  # noqa: E402

from literate_ai.cli.profile import (  # noqa: E402
    build_profile_report,
    parse_profile_log,
)
from literate_ai.diagnostics import operation_log  # noqa: E402


@contextmanager
def _suppress_source_tree_bytecode() -> Iterator[None]:
    """Keep coordinator and xdist bytecode out of the admitted checkout.

    The Makefile redirects bytecode beneath ``OBJ_DIR``, but this CI adapter is
    also invoked directly.  ``sys.dont_write_bytecode`` protects the coordinator;
    the environment setting carries the same invariant into xdist workers.  Restore
    both values because unit tests call :func:`main` in-process.
    """

    previous_environment = os.environ.get("PYTHONDONTWRITEBYTECODE")
    previous_runtime = sys.dont_write_bytecode
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    sys.dont_write_bytecode = True
    try:
        yield
    finally:
        sys.dont_write_bytecode = previous_runtime
        if previous_environment is None:
            os.environ.pop("PYTHONDONTWRITEBYTECODE", None)
        else:
            os.environ["PYTHONDONTWRITEBYTECODE"] = previous_environment


FAILURE_LOG_SCHEMA = "literate-ai/pytest-failure-record@1"
FAILURE_LOG_LIMIT_BYTES = 16 * 1024 * 1024
FAILURE_RECORD_TEXT_LIMIT = 64 * 1024
# Bytes kept back so the closing ``bound_exhausted`` marker fits in the bound.
_FAILURE_LOG_RESERVE = 256
_FAILURE_LOG_OPTION = "--failure-log="


def _bounded_text(text: str, limit: int) -> tuple[str, int]:
    """Keep the head and tail of ``text`` within ``limit`` characters."""

    if len(text) <= limit:
        return text, 0
    omitted = len(text) - limit
    head = limit // 2
    tail = limit - head
    marker = f"\n... [{omitted} characters omitted by failure-log bound] ...\n"
    return text[:head] + marker + text[len(text) - tail :], omitted


def _warn(message: str) -> None:
    """Best-effort diagnostic notice; a closed or broken stderr is ignored."""

    try:
        sys.stderr.write(message + "\n")
    except Exception:  # diagnostics must never mask pytest
        pass


def _worker_id(report: Any) -> str | None:
    gateway = getattr(getattr(report, "node", None), "gateway", None)
    worker = getattr(gateway, "id", None)
    return worker if isinstance(worker, str) else None


class FailureLog:
    """Append each failed pytest report to a flushed, size-bounded NDJSON file.

    The owner (:func:`main`) opens and closes the handle; this object is only
    registered as a coordinator plugin.  Every write is guarded: a diagnostic
    failure disables further diagnostics and is reported on stderr once, but it
    never raises into pytest, so the primary failure and exit code stand.
    """

    def __init__(
        self,
        stream: TextIO,
        *,
        limit_bytes: int = FAILURE_LOG_LIMIT_BYTES,
        text_limit: int = FAILURE_RECORD_TEXT_LIMIT,
    ) -> None:
        self._stream = stream
        self._limit = limit_bytes
        self._text_limit = text_limit
        self._written = 0
        self._sequence = 0
        self._omitted = 0
        self._exhausted = False
        self.disabled_reason: str | None = None
        self._append(
            {
                "schema": FAILURE_LOG_SCHEMA,
                "kind": "start",
                "limit_bytes": limit_bytes,
                "text_limit": text_limit,
            },
            force=True,
        )

    def _append(self, record: dict[str, Any], *, force: bool = False) -> bool:
        if self.disabled_reason is not None:
            return False
        line = json.dumps(record, sort_keys=True) + "\n"
        size = len(line.encode("utf-8"))
        budget = self._limit if force else self._limit - _FAILURE_LOG_RESERVE
        if self._written + size > budget:
            return False
        try:
            self._stream.write(line)
            self._stream.flush()
            os.fsync(self._stream.fileno())
        except Exception as error:  # diagnostics must never mask pytest
            self.disabled_reason = f"{type(error).__name__}: {error}"
            _warn(
                "profile_pytest: failure log disabled after write error: "
                f"{self.disabled_reason}"
            )
            return False
        self._written += size
        return True

    def pytest_runtest_logreport(self, report: Any) -> None:
        try:
            if not report.failed or self.disabled_reason is not None:
                return
            self._sequence += 1
            if self._exhausted:
                self._omitted += 1
                return
            text, truncated = _bounded_text(str(report.longreprtext), self._text_limit)
            record: dict[str, Any] = {
                "schema": FAILURE_LOG_SCHEMA,
                "kind": "failure",
                "sequence": self._sequence,
                "nodeid": report.nodeid,
                "when": report.when,
                "outcome": report.outcome,
                "head_line": getattr(report, "head_line", None),
                "worker": _worker_id(report),
                "longrepr": text,
                "longrepr_omitted_characters": truncated,
            }
            if self._append(record):
                return
            if self.disabled_reason is not None:
                return
            # Keep the identity even when the full text no longer fits.
            record["longrepr"] = None
            record["longrepr_omitted_characters"] = len(str(report.longreprtext))
            if self._append(record):
                return
            if self.disabled_reason is None:
                self._exhausted = True
                self._omitted += 1
        except Exception as error:  # diagnostics must never mask pytest
            if self.disabled_reason is None:
                self.disabled_reason = f"{type(error).__name__}: {error}"

    def finish(self) -> None:
        """Record how many failures the size bound dropped (best effort)."""

        if self._omitted:
            self._append(
                {
                    "schema": FAILURE_LOG_SCHEMA,
                    "kind": "bound_exhausted",
                    "omitted_failures": self._omitted,
                },
                force=True,
            )


def _split_failure_log(argv: list[str]) -> tuple[Path | None, list[str]]:
    if argv and argv[0].startswith(_FAILURE_LOG_OPTION):
        value = argv[0][len(_FAILURE_LOG_OPTION) :]
        if not value:
            raise SystemExit("profile_pytest.py: --failure-log needs a path")
        return Path(value), argv[1:]
    return None, argv


def _open_failure_log(path: Path) -> TextIO | None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        return path.open("w", encoding="utf-8")
    except Exception as error:  # diagnostics must never mask pytest
        sys.stderr.write(
            f"profile_pytest: failure log unavailable at {path}: "
            f"{type(error).__name__}: {error}\n"
        )
        return None


def _run_pytest(pytest_args: list[str], failure_path: Path | None) -> int:
    import pytest

    stream = None if failure_path is None else _open_failure_log(failure_path)
    if stream is None:
        return int(pytest.main(pytest_args))
    failure_log = FailureLog(stream)
    try:
        return int(pytest.main(pytest_args, plugins=[failure_log]))
    finally:
        failure_log.finish()
        try:
            stream.close()
        except Exception:  # never replace pytest's own outcome
            pass


def main(argv: list[str]) -> int:
    failure_path, argv = _split_failure_log(argv)
    if len(argv) < 3 or argv[2] != "--":
        raise SystemExit(
            "usage: profile_pytest.py [--failure-log=PATH] <log-path> "
            "<report-path> -- <pytest args...>"
        )
    log_path = Path(argv[0])
    report_path = Path(argv[1])
    pytest_args = argv[3:]

    with _suppress_source_tree_bytecode():
        with operation_log(log_path):
            exit_code = _run_pytest(pytest_args, failure_path)

    records = parse_profile_log(log_path)
    report = build_profile_report(records, {"exit_code": exit_code})
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, default=str) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

"""Consumer custody and bounded infrastructure retry for checkpointed runs.

TEST-CACHE-001 rows 6 and 7. Both apply to the generic gate and Python runners,
whose input coverage is unknown, so neither grants reuse:

* **Consumer lock.** One cross-process consumer holds a checkpoint state at a time.
  A second consumer, or a reset, refuses instead of interleaving its
  read-modify-write with a live run (which could lose known-failure debt).
* **Closing source check.** The Git subject (HEAD, status, the bytes of every
  changed or untracked path, and a metadata stamp of every Git-visible path) is
  observed before and after the run. A difference fails the run as
  ``changed-during-run``; a run is never accepted for a mixed candidate. The
  stamp (type, device, inode, size, mtime and ctime of every tracked and
  untracked non-ignored path) makes a change reverted during the run visible
  for Git-visible paths: restoring the bytes does not restore the ctime.
  Outside a Git work tree root the source is ``unobserved``, which changes
  nothing because these runners never reuse results. This is a before/after
  observation, not an atomic guard: inputs outside Git (and ignored files)
  remain unqualified, and a filesystem whose timestamps cannot tell two writes
  apart can hide a reverted change.
* **Bounded retry.** Only an owning producer can classify a failure as
  infrastructure, by raising :class:`InfrastructureFailure` before the gate's own
  work starts (today: the gate process could not be spawned for a transient
  resource reason). A gate's exit status is an assertion outcome and is never
  retried. Every attempt is retained, bound to the job, the attempt number, a
  fresh runner nonce and the producer identity; a pass after a retry is that
  attempt's own successful run, and exhaustion is a distinct non-zero status.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import secrets
import stat
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock

ATTEMPT_RECORD_SCHEMA = "literate-ai/gate-attempt@1"
MAX_GATE_ATTEMPTS = 2
INFRASTRUCTURE_EXHAUSTED_STATUS = 75
CONSUMER_BUSY_STATUS = 75
SOURCE_UNOBSERVED = "unobserved"
SOURCE_UNKNOWN_PREFIX = "unknown:"
# Spawn failures that mean the host was momentarily out of a resource. Anything
# else (a missing tool, a permission error) is configuration, never retried.
TRANSIENT_SPAWN_ERRNOS = frozenset(
    code
    for code in (
        errno.EAGAIN,
        errno.ENOMEM,
        errno.EMFILE,
        errno.ENFILE,
        getattr(errno, "ETXTBSY", None),
    )
    if code is not None
)


class CheckpointConsumerBusy(RuntimeError):
    """Another consumer holds this checkpoint state."""


class InfrastructureFailure(Exception):
    """An owning producer's typed statement that the attempt never started."""

    def __init__(self, producer: str, reason: str) -> None:
        if not producer or not reason:
            raise ValueError("infrastructure failures name a producer and a reason")
        super().__init__(f"{producer}: {reason}")
        self.producer = producer
        self.reason = reason


def spawn_failure(producer: str, exc: OSError) -> InfrastructureFailure | None:
    """Classify a process-spawn ``OSError``; ``None`` means not infrastructure."""

    if exc.errno not in TRANSIENT_SPAWN_ERRNOS:
        return None
    name = errno.errorcode.get(exc.errno or 0, str(exc.errno))
    return InfrastructureFailure(producer, f"spawn:{name}")


@dataclass(frozen=True, slots=True)
class GateAttempt:
    job: str
    attempt: int
    runner_nonce: str
    producer: str
    outcome: str  # passed | failed | infrastructure
    reason: str | None
    started_at: str
    finished_at: str
    schema: str = ATTEMPT_RECORD_SCHEMA

    def __post_init__(self) -> None:
        if self.outcome not in {"passed", "failed", "infrastructure"}:
            raise ValueError("attempt outcome is invalid")
        if self.attempt < 1 or len(self.runner_nonce) != 32:
            raise ValueError("attempt binding is invalid")


def new_runner_nonce() -> str:
    return secrets.token_hex(16)


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


def attempt_log_path(state_path: Path) -> Path:
    return state_path.with_name(state_path.name + ".attempts.jsonl")


def retain_attempt(state_path: Path, attempt: GateAttempt) -> None:
    """Append one attempt durably; earlier attempts are never rewritten."""

    path = attempt_log_path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(asdict(attempt), separators=(",", ":"), sort_keys=True) + "\n"
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0),
        0o600,
    )
    try:
        os.write(descriptor, line.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_attempts(state_path: Path) -> tuple[GateAttempt, ...]:
    try:
        text = attempt_log_path(state_path).read_text(encoding="utf-8")
    except FileNotFoundError:
        return ()
    return tuple(GateAttempt(**json.loads(line)) for line in text.splitlines() if line)


def consumer_lock_path(state_path: Path) -> Path:
    return state_path.with_name(state_path.name + ".lock")


@contextmanager
def checkpoint_consumer(state_path: Path) -> Iterator[None]:
    """Hold the one consumer lock of ``state_path`` without waiting for it."""

    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock = consumer_lock_path(state_path)
    acquired = False
    try:
        with exclusive_cache_lock(lock, timeout_seconds=0.0, fork_private=True):
            acquired = True
            yield
    except CacheLockError as exc:
        if acquired:
            raise
        raise CheckpointConsumerBusy(
            f"checkpoint state {state_path} is held by another consumer ({lock})"
        ) from exc


GIT_OBSERVATION_TIMEOUT_SECONDS = 120.0
MAX_OBSERVED_FILE_BYTES = 1 << 30
_READ_BLOCK = 1 << 20


class SourceUnknown(Exception):
    """A source fact could not be observed exactly; never a match."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _git_completed(root: Path, *arguments: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            ("git", "-C", str(root), *arguments),
            capture_output=True,
            check=False,
            timeout=GIT_OBSERVATION_TIMEOUT_SECONDS,
            # Git's "not a git repository" diagnostic is matched literally.
            env={**os.environ, "LC_ALL": "C", "LANGUAGE": ""},
        )
    except subprocess.TimeoutExpired as exc:
        raise SourceUnknown(f"git-{arguments[0]}:timeout") from exc
    except OSError as exc:
        raise SourceUnknown(f"git-{arguments[0]}:spawn:{exc.errno}") from exc


def _git(root: Path, *arguments: str) -> bytes:
    completed = _git_completed(root, *arguments)
    if completed.returncode != 0:
        raise SourceUnknown(f"git-{arguments[0]}:exit:{completed.returncode}")
    return completed.stdout


_NOT_A_REPOSITORY = b"not a git repository"


def _work_tree_root(resolved: Path) -> bool:
    """True for a Git work tree root; False only when Git PROVES it is not one.

    Git must run and either report that ``resolved`` is not in a repository
    (exit 128 with its "not a git repository" diagnostic) or name another
    top-level directory. A timeout, spawn or permission failure, or any other
    exit is :class:`SourceUnknown`, never a proven boundary.
    """

    completed = _git_completed(resolved, "rev-parse", "--show-toplevel")
    if completed.returncode == 128 and _NOT_A_REPOSITORY in completed.stderr:
        return False
    if completed.returncode != 0:
        raise SourceUnknown(f"git-rev-parse:exit:{completed.returncode}")
    top = completed.stdout.strip()
    if not top:
        raise SourceUnknown("git-rev-parse:empty-top-level")
    try:
        return Path(os.fsdecode(top)).resolve(strict=True) == resolved
    except OSError as exc:
        raise SourceUnknown(f"git-rev-parse:top-level:{exc.errno}") from exc


def _regular_digest(path: Path, observed: os.stat_result) -> str:
    """Hash a regular file without ever blocking on a substituted special file.

    The open never follows a link and never waits (``O_NONBLOCK``); the opened
    descriptor must be a regular file that is the node observed by ``lstat``, and
    exactly its size is read, with a bounded total.
    """

    if observed.st_size > MAX_OBSERVED_FILE_BYTES:
        raise SourceUnknown("file-too-large")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise SourceUnknown(f"open:{exc.errno}") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != (observed.st_dev, observed.st_ino)
            or opened.st_size != observed.st_size
        ):
            raise SourceUnknown("substituted")
        digest = hashlib.sha256()
        remaining = opened.st_size
        while remaining:
            block = os.read(descriptor, min(_READ_BLOCK, remaining))
            if not block:
                raise SourceUnknown("short-read")
            digest.update(block)
            remaining -= len(block)
        if os.read(descriptor, 1):
            raise SourceUnknown("grew-during-read")
        closing = os.fstat(descriptor)
        if (
            (closing.st_dev, closing.st_ino, closing.st_size)
            != (opened.st_dev, opened.st_ino, opened.st_size)
            or closing.st_mtime_ns != opened.st_mtime_ns
            or closing.st_ctime_ns != opened.st_ctime_ns
        ):
            raise SourceUnknown("changed-during-read")
    except OSError as exc:
        raise SourceUnknown(f"read:{exc.errno}") from exc
    finally:
        os.close(descriptor)
    return "sha256:" + digest.hexdigest()


def _path_digest(path: Path) -> str:
    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise SourceUnknown(f"lstat:{exc.errno}") from exc
    if stat.S_ISLNK(metadata.st_mode):
        try:
            target = os.readlink(path)
        except OSError as exc:
            raise SourceUnknown(f"readlink:{exc.errno}") from exc
        return "link:" + hashlib.sha256(os.fsencode(target)).hexdigest()
    if not stat.S_ISREG(metadata.st_mode):
        # Never opened: a directory (submodule) or special file is named by type.
        return f"mode:{stat.S_IFMT(metadata.st_mode)}"
    return _regular_digest(path, metadata)


def _path_stamp(path: Path) -> str:
    """The ``lstat`` metadata of one path; never opens or follows it."""

    try:
        metadata = os.lstat(path)
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise SourceUnknown(f"stamp-lstat:{exc.errno}") from exc
    return (
        f"{metadata.st_mode}:{metadata.st_dev}:{metadata.st_ino}:"
        f"{metadata.st_size}:{metadata.st_mtime_ns}:{metadata.st_ctime_ns}"
    )


def _work_tree_stamps(resolved: Path) -> str:
    """One digest of the metadata of every Git-visible path under ``resolved``.

    Git-visible means tracked (index) or untracked and not ignored. A write
    that is later reverted, or a delete followed by a re-create, leaves the
    bytes equal but changes the node's ctime (and usually its mtime or inode),
    so the stamp differs (TEST-CACHE-001 row 6, the reverted-change
    obligation). Ignored paths and inputs outside the work tree are not
    stamped.
    """

    listing = _git(
        resolved, "ls-files", "-z", "--cached", "--others", "--exclude-standard"
    )
    digest = hashlib.sha256()
    for path in sorted({item for item in listing.split(b"\0") if item}):
        digest.update(path + b"\0")
        digest.update(_path_stamp(resolved / os.fsdecode(path)).encode() + b"\0")
    return "sha256:" + digest.hexdigest()


def work_tree_observation(root: Path) -> str:
    """The metadata stamp of every Git-visible path at a Git work tree root.

    ``unobserved`` only where Git proves ``root`` is not a work tree root; any
    failure is ``unknown:<reason>`` and never matches (see :func:`source_match`).
    It runs no ``git status``, so a caller's own status probes keep their order.
    """

    try:
        try:
            resolved = Path(root).resolve(strict=True)
        except OSError as exc:
            raise SourceUnknown(f"root:{exc.errno}") from exc
        if not _work_tree_root(resolved):
            return SOURCE_UNOBSERVED
        return _work_tree_stamps(resolved)
    except SourceUnknown as exc:
        return f"{SOURCE_UNKNOWN_PREFIX}{exc.reason}"


def source_observation(root: Path) -> str:
    """Return one identity of the Git subject at ``root``.

    The identity covers HEAD, the full porcelain status (untracked files
    included, ignored files excluded) and the current bytes of every listed path,
    so editing an already-modified file is also seen. ``unobserved`` means Git
    ran and positively reported that ``root`` is not a Git work tree root. Any
    other failure to observe a fact, including the first probe, is
    ``unknown:<reason>``, which never equals another observation and fails the
    closing check; an error is never counted as an unchanged source.

    It also covers the metadata stamp of every Git-visible path
    (:func:`work_tree_observation`), so a change reverted during the run is
    seen for those paths.

    This is a LIMITED, Git-scoped before/after guard for the generic gate and
    Python runners only. Inputs outside Git (interpreter, toolchain,
    environment, ignored files, remote state) are not seen, nor is a revert on
    a filesystem whose timestamps cannot tell the two writes apart; it is not
    dependency coverage for any reusable pipeline.
    """

    try:
        try:
            resolved = Path(root).resolve(strict=True)
        except OSError as exc:
            raise SourceUnknown(f"root:{exc.errno}") from exc
        if not _work_tree_root(resolved):
            return SOURCE_UNOBSERVED
        head = _git(resolved, "rev-parse", "--verify", "HEAD^{commit}")
        status = _git(
            resolved, "status", "--porcelain=v1", "-z", "--untracked-files=all"
        )
        entries = status.split(b"\0")
        paths: list[bytes] = []
        index = 0
        while index < len(entries):
            entry = entries[index]
            index += 1
            if len(entry) < 4:
                continue
            paths.append(entry[3:])
            if entry[:1] in {b"R", b"C"} and index < len(entries):
                index += 1  # the rename source follows; its absence is in the status
        digest = hashlib.sha256()
        digest.update(head.strip() + b"\0" + status + b"\0")
        for path in sorted(set(paths)):
            digest.update(path + b"\0")
            digest.update(_path_digest(resolved / os.fsdecode(path)).encode() + b"\0")
        digest.update(b"stamps\0" + _work_tree_stamps(resolved).encode() + b"\0")
    except SourceUnknown as exc:
        return f"{SOURCE_UNKNOWN_PREFIX}{exc.reason}"
    return "sha256:" + digest.hexdigest()


def source_match(before: str, after: str) -> str:
    """``unchanged`` only for two equal exact observations; errors never match."""

    if before.startswith(SOURCE_UNKNOWN_PREFIX) or after.startswith(
        SOURCE_UNKNOWN_PREFIX
    ):
        return "unknown"
    if before == SOURCE_UNOBSERVED and after == SOURCE_UNOBSERVED:
        return SOURCE_UNOBSERVED
    if before == SOURCE_UNOBSERVED or after == SOURCE_UNOBSERVED:
        return "changed-during-run"
    return "unchanged" if before == after else "changed-during-run"


__all__ = [
    "ATTEMPT_RECORD_SCHEMA",
    "CONSUMER_BUSY_STATUS",
    "INFRASTRUCTURE_EXHAUSTED_STATUS",
    "MAX_GATE_ATTEMPTS",
    "SOURCE_UNKNOWN_PREFIX",
    "SOURCE_UNOBSERVED",
    "SourceUnknown",
    "TRANSIENT_SPAWN_ERRNOS",
    "CheckpointConsumerBusy",
    "GateAttempt",
    "InfrastructureFailure",
    "attempt_log_path",
    "checkpoint_consumer",
    "consumer_lock_path",
    "new_runner_nonce",
    "read_attempts",
    "retain_attempt",
    "source_match",
    "source_observation",
    "spawn_failure",
    "utc_now",
    "work_tree_observation",
]

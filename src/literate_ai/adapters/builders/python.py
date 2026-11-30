"""Authorization-gated Python bytecode builder used by conformance tests."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from literate_ai.security import (
    BuildAuthorization,
    BuildAuthorizationVerifier,
    BuildRequest,
    FailClosedBuildAuthorizationVerifier,
    SecurityProfile,
)

UNSANDBOXED_HOST_BUILD_PROFILE = "explicit-unsandboxed-host-build@1"
UNSANDBOXED_HOST_BUILD_PRIVILEGES = (
    "compiler",
    "devices",
    "host-filesystem",
    "network",
    "package-manager",
    "processes",
    "sandbox-escape",
    "secrets",
)
_SHA256_PREFIX = "sha256:"
_FILE_DIGEST_CHUNK_BYTES = 1024 * 1024
# Upper bound on one held image (a shared libpython is a few MiB); never unbounded.
DEFAULT_HELD_FILE_LIMIT_BYTES = 512 * 1024 * 1024
_MAX_STARTUP_SOURCE_BYTES = 16 * 1024 * 1024
DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS = 15.0
DEFAULT_PYTHON_BUILD_TIMEOUT_SECONDS = 60.0
DEFAULT_PYTHON_STDOUT_LIMIT_BYTES = 1024 * 1024
DEFAULT_PYTHON_STDERR_LIMIT_BYTES = 1024 * 1024
DEFAULT_OBSERVED_RESULT_LIMIT_BYTES = 8 * 1024 * 1024
# An observed execution must write nothing to stderr; this only bounds the drain.
_OBSERVED_STDERR_LIMIT_BYTES = 64 * 1024
_PYTHON_PROBE_PREFIX = "literate-ai-python-toolchain-v2:"
# Python toolchain identity schemas. v1 (implicit, no schema key) hashed the
# launcher, runtime and version facts only. v2 adds an explicit schema and the
# shared runtime library observation: its coverage and each held libpython
# file. A v1 digest can never equal a v2 digest (the v2 document carries its
# schema), and nothing here computes v1 for selection or comparison.
PYTHON_TOOLCHAIN_IDENTITY_V1 = "literate-ai/python-toolchain-identity@1"
PYTHON_TOOLCHAIN_IDENTITY_V2 = "literate-ai/python-toolchain-identity@2"
PYTHON_TOOLCHAIN_IDENTITY_SCHEMA = PYTHON_TOOLCHAIN_IDENTITY_V2
PYTHON_TOOLCHAIN_IDENTITY_SCHEMAS = (
    PYTHON_TOOLCHAIN_IDENTITY_V1,
    PYTHON_TOOLCHAIN_IDENTITY_V2,
)
# Shared runtime library coverage, part of the v2 identity. ``proc-self-maps``:
# the probe child read its own ``/proc/self/maps`` (an empty library list then
# means a static runtime). ``unobserved``: no such view (macOS, Windows, a Linux
# without ``/proc``); the identity records that it binds no shared library.
SHARED_RUNTIME_LIBRARIES_OBSERVED = "proc-self-maps"
SHARED_RUNTIME_LIBRARIES_UNOBSERVED = "unobserved"
_SHARED_RUNTIME_LIBRARY_COVERAGES = (
    SHARED_RUNTIME_LIBRARIES_OBSERVED,
    SHARED_RUNTIME_LIBRARIES_UNOBSERVED,
)
# The shared runtime library is whatever ``libpython`` image the probe child has
# mapped executable. Hosts without ``/proc`` (macOS, Windows) report none and
# ``unobserved``; coverage is claimed only when the maps named at least one
# executable file mapping (the interpreter itself always is one). A host that
# reported a library at selection must report the same one later.
_PYTHON_PROBE_SCRIPT = (
    "import json,sys\n"
    "def shared():\n"
    " try:\n"
    "  with open('/proc/self/maps','rb') as f:\n"
    "   lines=f.read().decode('utf-8','surrogateescape').splitlines()\n"
    " except OSError:\n"
    "  return 'unobserved',[]\n"
    " found=set()\n"
    " mapped=False\n"
    " for line in lines:\n"
    "  p=line.split(None,5)\n"
    "  if len(p)==6 and 'x' in p[1] and p[4]!='0' and p[5].startswith('/'):\n"
    "   mapped=True\n"
    "   if p[5].rsplit('/',1)[-1].startswith('libpython'):\n"
    "    found.add(p[5])\n"
    " return ('proc-self-maps' if mapped else 'unobserved'),sorted(found)\n"
    "coverage,libraries=shared()\n"
    "print('literate-ai-python-toolchain-v2:' + json.dumps({"
    "'cache_tag':sys.implementation.cache_tag,"
    "'executable':sys.executable,"
    "'implementation':sys.implementation.name,"
    "'shared_libraries':libraries,"
    "'shared_library_coverage':coverage,"
    "'version':sys.version,"
    "'version_info':list(sys.version_info)"
    "},sort_keys=True,separators=(',',':')))\n"
)
_MAX_SHARED_RUNTIME_LIBRARIES = 4
_PYTHON_COMPILE_SCRIPT = (
    "import json,pathlib,py_compile,sys\n"
    "source,target=map(pathlib.Path,sys.argv[1:3])\n"
    "for relative in json.loads(sys.stdin.buffer.read().decode('utf-8')):\n"
    " py_compile.compile(source/relative,"
    "cfile=target/pathlib.Path(relative).with_suffix('.pyc'),dfile=relative,"
    "doraise=True,invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)\n"
)
_PYTHON_COMPILE_BATCH_FILES = 64
_PYTHON_COMPILE_BATCH_BYTES = 64 * 1024


class BuildError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _require_digest(value: str, label: str) -> None:
    if not isinstance(value, str) or not value.startswith(_SHA256_PREFIX):
        raise ValueError(f"{label} must be a sha256 digest")
    encoded = value.removeprefix(_SHA256_PREFIX)
    if len(encoded) != 64 or encoded != encoded.casefold():
        raise ValueError(f"{label} must be a sha256 digest")
    try:
        int(encoded, 16)
    except ValueError as exc:
        raise ValueError(f"{label} must be a sha256 digest") from exc


def executable_file_digest(path: Path) -> str:
    """Read every executable byte; optional private DATA reuse is bounded."""

    from ._executable_digest_data import executable_digest_observation

    factory = hashlib.sha256
    with executable_digest_observation(path, factory, _FILE_DIGEST_CHUNK_BYTES) as (
        consume,
        finish,
    ):
        try:
            with path.open("rb") as stream:
                consume(stream)
        except OSError as exc:
            raise BuildError(
                "builder.toolchain_unavailable",
                f"Toolchain executable is unavailable: {path}",
            ) from exc
        value = finish()
        return f"sha256:{value}"


@dataclass(frozen=True, slots=True)
class HeldFileIdentity:
    """Exact bytes read through one owner-held descriptor and its ``fstat`` facts.

    ``executable_file_digest`` takes a path and opens it internally, so it says
    nothing about a descriptor the caller holds. This record is produced only by
    ``held_descriptor_digest`` from a descriptor its owner opened. It identifies
    the inode the descriptor names, not whatever a path names later.
    """

    device: int
    inode: int
    size: int
    ctime_ns: int
    digest: str

    def __post_init__(self) -> None:
        if any(
            type(value) is not int or value < 0
            for value in (self.device, self.inode, self.size, self.ctime_ns)
        ):
            raise ValueError("Held file identity requires exact stat facts")
        _require_digest(self.digest, "Held file digest")


def open_held_file(path: Path | str) -> int:
    """Open one regular file for owner-held, read-only digesting.

    The descriptor is close-on-exec and opened non-blocking so a FIFO planted at
    the path cannot stall the owner; ``held_descriptor_digest`` then refuses any
    non-regular file. The caller owns and must close the descriptor.
    """

    flags = os.O_RDONLY
    for name in ("O_CLOEXEC", "O_NONBLOCK", "O_NOCTTY", "O_BINARY"):
        flags |= getattr(os, name, 0)
    try:
        return os.open(path, flags)
    except OSError as exc:
        raise BuildError(
            "builder.held_file_unavailable",
            f"File could not be opened for held-descriptor digesting: {path}",
        ) from exc


def _read_at(descriptor: int, size: int, offset: int) -> bytes:
    pread = getattr(os, "pread", None)
    if pread is not None:
        return pread(descriptor, size, offset)
    os.lseek(descriptor, offset, os.SEEK_SET)
    return os.read(descriptor, size)


def _held_stat_key(value: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_ctime_ns,
        stat.S_IFMT(value.st_mode),
    )


def held_descriptor_digest(
    descriptor: int,
    expected: HeldFileIdentity | None = None,
    *,
    maximum_bytes: int = DEFAULT_HELD_FILE_LIMIT_BYTES,
    deadline: float | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> HeldFileIdentity:
    """Digest every byte readable through an owner-held descriptor, bounded.

    The size reported by the first ``fstat`` is checked against ``maximum_bytes``
    BEFORE any byte is read, and the read never goes past it, so a file that keeps
    growing cannot keep the owner hashing. ``deadline`` (a ``time.monotonic``
    value) and ``cancelled`` are checked before every chunk. ``fstat`` device,
    inode, size and ctime must be identical before and after the read, and exactly
    ``size`` bytes must be read. With ``expected`` the whole identity must match it,
    which detects in-place modification of the held inode even when its mtime was
    restored (ctime cannot be set by unprivileged users). It never detects a path
    being pointed at another inode; callers compare the inode separately.
    """

    if type(maximum_bytes) is not int or maximum_bytes < 0:
        raise ValueError("Held file limit must be a non-negative integer")
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise BuildError(
                "builder.held_file_invalid", "Held descriptor is not a regular file"
            )
        if before.st_size > maximum_bytes:
            raise BuildError(
                "builder.held_file_too_large", "Held file exceeds its size budget"
            )
        digest = hashlib.sha256()
        offset = 0
        while offset < before.st_size:
            _require_held_read_live(deadline, cancelled)
            chunk = _read_at(
                descriptor,
                min(_FILE_DIGEST_CHUNK_BYTES, before.st_size - offset),
                offset,
            )
            if not chunk:
                break
            digest.update(chunk)
            offset += len(chunk)
        after = os.fstat(descriptor)
    except OSError as exc:
        raise BuildError(
            "builder.held_file_unavailable", "Held descriptor could not be read"
        ) from exc
    if _held_stat_key(before) != _held_stat_key(after) or offset != after.st_size:
        raise BuildError(
            "builder.held_file_changed", "Held file changed while it was digested"
        )
    observed = HeldFileIdentity(
        device=after.st_dev,
        inode=after.st_ino,
        size=after.st_size,
        ctime_ns=after.st_ctime_ns,
        digest=f"sha256:{digest.hexdigest()}",
    )
    if expected is not None and observed != expected:
        raise BuildError(
            "builder.held_file_changed", "Held file differs from its recorded identity"
        )
    return observed


def _require_held_read_live(
    deadline: float | None, cancelled: Callable[[], bool] | None
) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise BuildError(
            "builder.held_file_timeout", "Held file digest exceeded its deadline"
        )
    if cancelled is not None and cancelled():
        raise BuildError("builder.held_file_cancelled", "Held file digest cancelled")


def _held_path_identity(
    path: Path | str,
    *,
    timeout_seconds: float = DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
    maximum_bytes: int = DEFAULT_HELD_FILE_LIMIT_BYTES,
) -> HeldFileIdentity:
    descriptor = open_held_file(path)
    try:
        return held_descriptor_digest(
            descriptor,
            maximum_bytes=maximum_bytes,
            deadline=time.monotonic() + timeout_seconds,
        )
    finally:
        os.close(descriptor)


def _held_path_digest(
    path: Path | str,
    *,
    timeout_seconds: float = DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
) -> str:
    return _held_path_identity(path, timeout_seconds=timeout_seconds).digest


def _run_bounded_process(*args: object, **kwargs: object):
    # Imported lazily because the shared process helper imports BuildError from this
    # module. At invocation time this module is fully initialized.
    from ._process import run_bounded_process

    return run_bounded_process(*args, **kwargs)


def controlled_python_environment(environment: Mapping[str, str]) -> dict[str, str]:
    """Remove ambient Python startup/import hooks from toolchain subprocesses."""

    return {
        key: value
        for key, value in environment.items()
        if not key.casefold().startswith("python")
    }


def _python_toolchain_identity_v1(
    *,
    command: tuple[str, ...],
    launcher_executable: str,
    launcher_digest: str,
    runtime_executable: str,
    runtime_digest: str,
    implementation: str,
    version: str,
    version_info: tuple[int, int, int, str, int],
    cache_tag: str,
) -> str:
    """The retired v1 digest, which omitted every shared runtime library.

    Kept only so a v1 record can be explained and so tests can show that a v1
    value never matches v2. Selection, revalidation and every comparison use
    ``PythonToolchain.identity`` (v2); nothing may substitute this for it.
    """

    encoded = json.dumps(
        {
            "cache_tag": cache_tag,
            "command": list(command),
            "implementation": implementation,
            "launcher_digest": launcher_digest,
            "launcher_executable": launcher_executable,
            "runtime_digest": runtime_digest,
            "runtime_executable": runtime_executable,
            "version": version,
            "version_info": list(version_info),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def python_toolchain_identity_is_retired_v1(
    toolchain: object, recorded: object
) -> bool:
    """Whether ``recorded`` is the retired v1 digest of exactly this toolchain.

    Diagnostic only: it lets a consumer whose record has no schema field name
    the requalify cause after it has ALREADY refused the mismatch. It never
    admits anything; a True result is still a refusal.
    """

    if type(toolchain) is not PythonToolchain or not isinstance(recorded, str):
        return False
    return recorded == _python_toolchain_identity_v1(
        command=toolchain.command,
        launcher_executable=toolchain.launcher_executable,
        launcher_digest=toolchain.launcher_digest,
        runtime_executable=toolchain.runtime_executable,
        runtime_digest=toolchain.runtime_digest,
        implementation=toolchain.implementation,
        version=toolchain.version,
        version_info=toolchain.version_info,
        cache_tag=toolchain.cache_tag,
    )


def _python_toolchain_identity_document(
    *,
    command: tuple[str, ...],
    launcher_executable: str,
    launcher_digest: str,
    runtime_executable: str,
    runtime_digest: str,
    implementation: str,
    version: str,
    version_info: tuple[int, int, int, str, int],
    cache_tag: str,
    shared_runtime_library_coverage: str,
    shared_runtime_libraries: tuple[tuple[str, str], ...],
    shared_runtime_library_files: tuple[tuple[str, int, int, int], ...],
) -> dict[str, object]:
    return {
        "schema": PYTHON_TOOLCHAIN_IDENTITY_V2,
        "cache_tag": cache_tag,
        "command": list(command),
        "implementation": implementation,
        "launcher_digest": launcher_digest,
        "launcher_executable": launcher_executable,
        "runtime_digest": runtime_digest,
        "runtime_executable": runtime_executable,
        "shared_runtime_libraries": {
            "coverage": shared_runtime_library_coverage,
            "files": [
                {
                    "device": device,
                    "digest": digest,
                    "inode": inode,
                    "path": path,
                    "size": size,
                }
                for (path, digest), (_path, device, inode, size) in zip(
                    shared_runtime_libraries, shared_runtime_library_files, strict=True
                )
            ],
        },
        "version": version,
        "version_info": list(version_info),
    }


def _python_toolchain_identity(document: Mapping[str, object]) -> str:
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


@dataclass(frozen=True, slots=True)
class PythonToolchain:
    """One Python command with exact invocation, launcher, runtime, and version.

    The invocation path is retained so virtual environments and shims preserve their
    semantics. Its resolved launcher bytes and the runtime executable reported by the
    interpreter are both bound. They are checked around subprocesses; this detects
    temporal drift but is not an atomic operating-system execution lock.

    ``shared_runtime_libraries`` records each ``libpython`` image the selection
    probe had mapped executable, as ``(path, digest)``, and
    ``shared_runtime_library_files`` the held file of each, as ``(path, device,
    inode, size)``, read through one owner-held descriptor. Both are empty for a
    static runtime, and on a host with no ``/proc`` view, where
    ``shared_runtime_library_coverage`` is ``unobserved`` instead of
    ``proc-self-maps``. Revalidation rechecks every held library and fails
    closed.

    ``identity`` is schema v2 (``PYTHON_TOOLCHAIN_IDENTITY_SCHEMA``): the v1
    launcher, runtime and version facts plus the coverage and every held
    library's path, device, inode, size and digest. A libpython replacement,
    in place or by rename and with or without a restored mtime, therefore
    changes the identity, as does the same bytes at another path or inode. An
    ``unobserved`` identity is never equal to an observed one: it claims no
    shared library coverage it does not have.
    """

    command: tuple[str, ...]
    launcher_executable: str
    launcher_digest: str
    runtime_executable: str
    runtime_digest: str
    implementation: str
    version: str
    version_info: tuple[int, int, int, str, int]
    cache_tag: str
    shared_runtime_libraries: tuple[tuple[str, str], ...] = ()
    shared_runtime_library_coverage: str = SHARED_RUNTIME_LIBRARIES_UNOBSERVED
    shared_runtime_library_files: tuple[tuple[str, int, int, int], ...] = ()
    identity: str = field(init=False)

    identity_schema = PYTHON_TOOLCHAIN_IDENTITY_SCHEMA

    def __post_init__(self) -> None:
        _require_shared_runtime_libraries(self.shared_runtime_libraries)
        _require_shared_runtime_library_files(
            self.shared_runtime_library_coverage,
            self.shared_runtime_libraries,
            self.shared_runtime_library_files,
        )
        if (
            not isinstance(self.command, tuple)
            or not self.command
            or any(not isinstance(item, str) or not item for item in self.command)
            or not all(
                isinstance(value, str) and value
                for value in (
                    self.launcher_executable,
                    self.runtime_executable,
                    self.implementation,
                    self.version,
                    self.cache_tag,
                )
            )
        ):
            raise ValueError("Python toolchain fields cannot be empty")
        if (
            not isinstance(self.version_info, tuple)
            or len(self.version_info) != 5
            or any(type(item) is not int for item in self.version_info[:3])
            or not isinstance(self.version_info[3], str)
            or type(self.version_info[4]) is not int
            or self.version_info[0] != 3
        ):
            raise ValueError("Python toolchain requires a Python 3 version tuple")
        _require_digest(self.launcher_digest, "Python launcher identity")
        _require_digest(self.runtime_digest, "Python runtime identity")
        object.__setattr__(
            self,
            "identity",
            _python_toolchain_identity(self.identity_document()),
        )

    def identity_document(self) -> dict[str, object]:
        """The exact v2 document whose canonical digest is ``identity``."""

        return _python_toolchain_identity_document(
            command=self.command,
            launcher_executable=self.launcher_executable,
            launcher_digest=self.launcher_digest,
            runtime_executable=self.runtime_executable,
            runtime_digest=self.runtime_digest,
            implementation=self.implementation,
            version=self.version,
            version_info=self.version_info,
            cache_tag=self.cache_tag,
            shared_runtime_library_coverage=self.shared_runtime_library_coverage,
            shared_runtime_libraries=self.shared_runtime_libraries,
            shared_runtime_library_files=self.shared_runtime_library_files,
        )

    @property
    def executable(self) -> str:
        """Compatibility alias for the exact invocation path."""

        return self.command[0]

    @property
    def executable_digest(self) -> str:
        """Compatibility alias for the resolved launcher byte identity."""

        return self.launcher_digest

    def _require_launcher_unchanged(self) -> None:
        try:
            launcher = Path(self.command[0]).resolve(strict=True)
        except OSError as exc:
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python launcher became unavailable after toolchain selection",
            ) from exc
        if str(launcher) != self.launcher_executable or not launcher.is_file():
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python launcher path changed after toolchain selection",
            )
        if executable_file_digest(launcher) != self.launcher_digest:
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python launcher bytes changed after toolchain selection",
            )

    def _require_files_unchanged(self) -> None:
        """Compare original launcher/runtime files without invoking Python.

        Full runtime selection and version probes still belong to require_unchanged
        before final local comparisons. This is temporal file continuity only.
        """
        self._require_launcher_unchanged()
        try:
            runtime = Path(self.runtime_executable).resolve(strict=True)
        except OSError as exc:
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python runtime became unavailable after toolchain selection",
            ) from exc
        if str(runtime) != self.runtime_executable or not runtime.is_file():
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python runtime path changed after toolchain selection",
            )
        if executable_file_digest(runtime) != self.runtime_digest:
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python runtime bytes changed after toolchain selection",
            )
        self._require_shared_runtime_libraries_unchanged()

    def _require_shared_runtime_libraries_unchanged(self) -> None:
        for (path, digest), (_path, device, inode, size) in zip(
            self.shared_runtime_libraries,
            self.shared_runtime_library_files,
            strict=True,
        ):
            try:
                current = _held_path_identity(path)
            except BuildError as exc:
                raise BuildError(
                    "builder.python_toolchain_changed",
                    "Python shared runtime library became unavailable after "
                    "toolchain selection",
                ) from exc
            if current.digest != digest:
                raise BuildError(
                    "builder.python_toolchain_changed",
                    "Python shared runtime library bytes changed after toolchain "
                    "selection",
                )
            if (current.device, current.inode, current.size) != (device, inode, size):
                raise BuildError(
                    "builder.python_toolchain_changed",
                    "Python shared runtime library file changed after toolchain "
                    "selection",
                )

    def require_unchanged(
        self,
        environment: Mapping[str, str] | None = None,
        *,
        timeout_seconds: float = DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
        stdout_limit_bytes: int = DEFAULT_PYTHON_STDOUT_LIMIT_BYTES,
        stderr_limit_bytes: int = DEFAULT_PYTHON_STDERR_LIMIT_BYTES,
    ) -> None:
        configured = dict(os.environ if environment is None else environment)
        self._require_launcher_unchanged()
        try:
            probe = _probe_python_command(
                self.command,
                configured,
                timeout_seconds=timeout_seconds,
                stdout_limit_bytes=stdout_limit_bytes,
                stderr_limit_bytes=stderr_limit_bytes,
            )
        except BuildError as exc:
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python runtime could not be revalidated after toolchain selection",
            ) from exc
        self._require_launcher_unchanged()
        current = (
            probe.runtime_executable,
            probe.runtime_digest,
            probe.implementation,
            probe.version,
            probe.version_info,
            probe.cache_tag,
            probe.shared_runtime_libraries,
            probe.shared_runtime_library_coverage,
            probe.shared_runtime_library_files,
        )
        expected = (
            self.runtime_executable,
            self.runtime_digest,
            self.implementation,
            self.version,
            self.version_info,
            self.cache_tag,
            self.shared_runtime_libraries,
            self.shared_runtime_library_coverage,
            self.shared_runtime_library_files,
        )
        if current != expected:
            raise BuildError(
                "builder.python_toolchain_changed",
                "Python runtime identity changed after toolchain selection",
            )
        # The probe digested the libraries its own child mapped; recheck the
        # recorded paths after it too, so a replacement racing the probe is seen.
        self._require_shared_runtime_libraries_unchanged()

    def execution_subject(
        self,
        flags: Sequence[str],
        environment: Mapping[str, str],
        *,
        cwd: Path | None = None,
        timeout_seconds: float = DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
        startup_archive: SealedStartupArchive | None = None,
        direct_runtime: bool = False,
    ) -> PythonExecutionSubject | PythonExecutionSubjectUnsupported:
        """Observe what one child started with ``flags`` and ``environment`` ran.

        Optional and effectful: it spawns a probe child with exactly these flags and
        this environment (nothing inherited) and observes it at a ready handshake.
        On a host without ``/proc`` it returns ``PythonExecutionSubjectUnsupported``,
        which a consumer treats as Unknown; it never fails an existing build. A
        detected change raises ``builder.python_execution_subject_changed`` and an
        unverifiable shape ``builder.python_execution_subject_unknown``. The result
        is always incomplete; see ``PythonExecutionSubject``.

        With ``startup_archive`` (see ``sealed_startup_archive``) the child inherits
        that sealed descriptor and ``PYTHONPATH`` names it; ``environment`` must not
        set ``PYTHONPATH`` itself. Every startup module must then come from the
        archive through ``zipimporter``, and at ready the child's descriptor must
        be the parent's sealed inode with its exact size and bytes. Anything else
        is ``builder.python_execution_subject_unknown``. This is observation only.

        ``direct_runtime`` starts ``runtime_executable`` itself instead of the
        invocation ``command`` (a virtual-environment launcher, for example).
        """

        return _observe_execution_subject(
            self,
            flags,
            environment,
            cwd=cwd,
            timeout_seconds=timeout_seconds,
            startup_archive=startup_archive,
            direct_runtime=direct_runtime,
        )

    def observed_execution(
        self,
        flags: Sequence[str],
        environment: Mapping[str, str],
        code: str,
        payload: bytes,
        *,
        cwd: Path | None,
        deadline_seconds: float,
        result_prefix: bytes,
        startup_archive: SealedStartupArchive | None = None,
        direct_runtime: bool = False,
        result_limit_bytes: int = DEFAULT_OBSERVED_RESULT_LIMIT_BYTES,
        mediation: object | None = None,
        mediation_deadline: object | None = None,
        mediation_projection: object | None = None,
    ) -> ObservedPythonExecution | PythonExecutionSubjectUnsupported:
        """Run ``code`` in ONE child and observe that same child twice.

        The child first writes the subject report (``ready``) and then runs
        ``code``, which reads ``payload`` from stdin, writes one line starting
        with ``result_prefix`` (``result``) and waits for one release line. The
        subject is observed at ready, before the payload; at result the maps must
        be unchanged and every held file and the startup archive unchanged
        before the child is released. It must then exit 0 with nothing on
        stderr and no further output, within ``deadline_seconds`` in total.

        The result is an observation, never coverage: the subject stays
        incomplete, and a host without ``/proc`` is Unsupported (Unknown).

        With ``mediation`` (a live ``MediationAuthority`` whose namespace holds
        the runtime, the owned working directory and the sealed archive) and
        ``mediation_deadline`` (the caller's ONE ``MediationDeadline``) the SAME
        child runs under native-input mediation; see ``_observe_mediated_child``.
        ``deadline_seconds`` can then only tighten that deadline. The unmediated
        path is unchanged.
        """

        if not isinstance(code, str) or not code:
            raise ValueError("Observed execution code must be non-empty text")
        if type(payload) is not bytes:
            raise ValueError("Observed execution payload must be bytes")
        if type(result_prefix) is not bytes or not result_prefix:
            raise ValueError("Observed execution result prefix must be bytes")
        if type(result_limit_bytes) is not int or result_limit_bytes <= 0:
            raise ValueError("Observed execution result limit must be positive")
        if type(deadline_seconds) not in (int, float):
            raise ValueError("Observed execution deadline must be a number")
        if (mediation is None) != (mediation_deadline is None):
            raise ValueError("Mediation needs its authority and its one deadline")
        if mediation is not None:
            return _observe_mediated_child(
                self,
                flags,
                environment,
                _EXECUTION_SUBJECT_REPORT + code,
                payload,
                authority=mediation,
                deadline=mediation_deadline,
                deadline_seconds=deadline_seconds,
                startup_archive=startup_archive,
                direct_runtime=direct_runtime,
                result_prefix=result_prefix,
                result_limit=result_limit_bytes,
                projection=mediation_projection,
            )
        subject, exchanged = _observe_child(
            self,
            flags,
            environment,
            _EXECUTION_SUBJECT_REPORT + code,
            cwd=cwd,
            deadline_seconds=deadline_seconds,
            startup_archive=startup_archive,
            direct_runtime=direct_runtime,
            exchange=(
                payload,
                result_prefix,
                result_limit_bytes,
                _OBSERVED_STDERR_LIMIT_BYTES,
            ),
        )
        if not isinstance(subject, PythonExecutionSubject):
            return subject
        ready, result, value = exchanged
        return ObservedPythonExecution(subject, value, (ready, result))


@dataclass(frozen=True, slots=True)
class _PythonProbe:
    runtime_executable: str
    runtime_digest: str
    implementation: str
    version: str
    version_info: tuple[int, int, int, str, int]
    cache_tag: str
    shared_runtime_libraries: tuple[tuple[str, str], ...] = ()
    shared_runtime_library_coverage: str = SHARED_RUNTIME_LIBRARIES_UNOBSERVED
    shared_runtime_library_files: tuple[tuple[str, int, int, int], ...] = ()


def _require_shared_runtime_libraries(value: object) -> None:
    if (
        not isinstance(value, tuple)
        or len(value) > _MAX_SHARED_RUNTIME_LIBRARIES
        or any(
            not isinstance(item, tuple)
            or len(item) != 2
            or not isinstance(item[0], str)
            or not item[0]
            for item in value
        )
        or [item[0] for item in value] != sorted({item[0] for item in value})
    ):
        raise ValueError("Python shared runtime libraries must be unique sorted pairs")
    for _path, digest in value:
        _require_digest(digest, "Python shared runtime library identity")


def _require_shared_runtime_library_files(
    coverage: object,
    libraries: tuple[tuple[str, str], ...],
    files: object,
) -> None:
    if coverage not in _SHARED_RUNTIME_LIBRARY_COVERAGES:
        raise ValueError("Python shared runtime library coverage is not recognized")
    if (
        not isinstance(files, tuple)
        or len(files) != len(libraries)
        or any(
            not isinstance(item, tuple)
            or len(item) != 4
            or item[0] != library[0]
            or any(type(fact) is not int or fact < 0 for fact in item[1:])
            for item, library in zip(files, libraries, strict=False)
        )
    ):
        raise ValueError(
            "Python shared runtime library files must name each library's "
            "held device, inode and size"
        )
    if coverage == SHARED_RUNTIME_LIBRARIES_UNOBSERVED and libraries:
        raise ValueError("Unobserved shared runtime libraries cannot be recorded")


def _shared_runtime_library_paths(maps: str) -> tuple[str, tuple[str, ...]]:
    """Coverage and ``libpython`` paths in one ``/proc/<pid>/maps`` text.

    The same rule as the selection probe child applies, for a process that
    reads its own maps without starting a probe.
    """

    found: set[str] = set()
    mapped = False
    for line in maps.splitlines():
        parts = line.split(None, 5)
        if (
            len(parts) == 6
            and "x" in parts[1]
            and parts[4] != "0"
            and parts[5].startswith("/")
        ):
            mapped = True
            if parts[5].rsplit("/", 1)[-1].startswith("libpython"):
                found.add(parts[5])
    coverage = (
        SHARED_RUNTIME_LIBRARIES_OBSERVED
        if mapped
        else SHARED_RUNTIME_LIBRARIES_UNOBSERVED
    )
    return coverage, tuple(sorted(found))


def _held_shared_runtime_libraries(
    paths: Sequence[str], *, maximum_bytes: int = DEFAULT_HELD_FILE_LIMIT_BYTES
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, int, int, int], ...]]:
    libraries, files = [], []
    for item in paths:
        path = Path(item)
        if not path.is_absolute():
            raise BuildError(
                "builder.python_version_failed",
                "Python candidate reported a relative shared runtime library",
            )
        try:
            held = _held_path_identity(path, maximum_bytes=maximum_bytes)
        except BuildError as exc:
            raise BuildError(
                "builder.python_toolchain_unavailable",
                "Python candidate's shared runtime library is unavailable",
            ) from exc
        libraries.append((str(path), held.digest))
        files.append((str(path), held.device, held.inode, held.size))
    return tuple(libraries), tuple(files)


def _probe_shared_runtime_libraries(
    raw: object, coverage: object
) -> tuple[tuple[tuple[str, str], ...], tuple[tuple[str, int, int, int], ...]]:
    if (
        coverage not in _SHARED_RUNTIME_LIBRARY_COVERAGES
        or not isinstance(raw, list)
        or len(raw) > _MAX_SHARED_RUNTIME_LIBRARIES
        or any(not isinstance(item, str) or not item for item in raw)
        or raw != sorted(set(raw))
        or (coverage == SHARED_RUNTIME_LIBRARIES_UNOBSERVED and raw)
    ):
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate reported invalid shared runtime libraries",
        )
    return _held_shared_runtime_libraries(raw)


# Bounds for a process reading its OWN maps. The text is retained until parsed,
# so the caller's metadata budget caps it; a path longer than the Linux PATH_MAX
# cannot be a mapped file.
_MAX_MAPPED_PATH_BYTES = 4096
_PROC_MAPS_READ_CHUNK_BYTES = 64 * 1024


def _read_bounded_proc_maps(path: str, maximum_bytes: int) -> str | None:
    """At most ``maximum_bytes`` of one maps file; None if it cannot be opened.

    ``/proc`` reports size 0, so no ``stat`` bounds it: every read requests at
    most the bytes left before ``maximum_bytes + 1``, and one byte over the
    budget refuses before anything is parsed. The descriptor is always closed.
    """

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(
                    descriptor,
                    min(_PROC_MAPS_READ_CHUNK_BYTES, maximum_bytes + 1 - total),
                )
            except OSError as exc:
                raise BuildError(
                    "builder.python_version_failed",
                    "Python runtime maps could not be read",
                ) from exc
            if not chunk:
                break
            total += len(chunk)
            if total > maximum_bytes:
                raise BuildError(
                    "builder.python_maps_too_large",
                    "Python runtime maps exceed their metadata budget",
                )
            chunks.append(chunk)
    finally:
        os.close(descriptor)
    return b"".join(chunks).decode("utf-8", "surrogateescape")


def _running_shared_runtime_libraries(
    *, maximum_bytes: int, maximum_maps_bytes: int
) -> tuple[str, tuple[tuple[str, str], ...], tuple[tuple[str, int, int, int], ...]]:
    """Coverage, libraries and held files for THIS process, without a probe.

    For an owner that certifies the interpreter it is running in and must not
    start a process. ``maximum_maps_bytes`` is the caller's remaining metadata
    budget for the maps text; ``maximum_bytes`` bounds each held library read.
    Over-budget maps, too many libraries or an oversized path are refused
    before any library is opened. Without a ``/proc`` view it reports
    ``unobserved``.
    """

    for name, value in (
        ("maximum_bytes", maximum_bytes),
        ("maximum_maps_bytes", maximum_maps_bytes),
    ):
        if type(value) is not int or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    maps = _read_bounded_proc_maps(f"{_PROC_ROOT}/self/maps", maximum_maps_bytes)
    if maps is None:
        return SHARED_RUNTIME_LIBRARIES_UNOBSERVED, (), ()
    coverage, paths = _shared_runtime_library_paths(maps)
    if len(paths) > _MAX_SHARED_RUNTIME_LIBRARIES or any(
        len(os.fsencode(path)) > _MAX_MAPPED_PATH_BYTES for path in paths
    ):
        raise BuildError(
            "builder.python_version_failed",
            "Python runtime maps name too many or oversized shared runtime libraries",
        )
    libraries, files = _held_shared_runtime_libraries(
        paths, maximum_bytes=maximum_bytes
    )
    return coverage, libraries, files


def _probe_python_command(
    command: tuple[str, ...],
    environment: Mapping[str, str],
    *,
    timeout_seconds: float,
    stdout_limit_bytes: int,
    stderr_limit_bytes: int,
) -> _PythonProbe:
    completed = _run_bounded_process(
        [*command, "-I", "-S", "-c", _PYTHON_PROBE_SCRIPT],
        cwd=None,
        environment=controlled_python_environment(environment),
        timeout_seconds=timeout_seconds,
        stdout_limit_bytes=stdout_limit_bytes,
        stderr_limit_bytes=stderr_limit_bytes,
        error_prefix="builder.python_version",
    )
    if completed.returncode != 0 or completed.stderr:
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate did not complete the isolated version probe",
        )
    try:
        lines = completed.stdout.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate reported a non-UTF-8 version",
        ) from exc
    if len(lines) != 1 or not lines[0].startswith(_PYTHON_PROBE_PREFIX):
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate did not report the expected probe record",
        )
    try:
        raw = json.loads(lines[0].removeprefix(_PYTHON_PROBE_PREFIX))
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate reported an invalid probe record",
        ) from exc
    if not isinstance(raw, dict) or set(raw) != {
        "cache_tag",
        "executable",
        "implementation",
        "shared_libraries",
        "shared_library_coverage",
        "version",
        "version_info",
    }:
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate reported an incomplete probe record",
        )
    raw_version = raw["version_info"]
    if (
        not isinstance(raw_version, list)
        or len(raw_version) != 5
        or any(type(item) is not int for item in raw_version[:3])
        or not isinstance(raw_version[3], str)
        or type(raw_version[4]) is not int
        or raw_version[0] != 3
    ):
        raise BuildError(
            "builder.python_version_unsupported",
            "Python candidate is not a Python 3 runtime",
        )
    string_fields = (
        raw["cache_tag"],
        raw["executable"],
        raw["implementation"],
        raw["version"],
    )
    if any(not isinstance(value, str) or not value for value in string_fields):
        raise BuildError(
            "builder.python_version_failed",
            "Python candidate reported empty runtime identity fields",
        )
    try:
        runtime = Path(raw["executable"]).resolve(strict=True)
    except OSError as exc:
        raise BuildError(
            "builder.python_toolchain_unavailable",
            "Python candidate's runtime executable is unavailable",
        ) from exc
    if not runtime.is_file():
        raise BuildError(
            "builder.python_toolchain_unavailable",
            "Python candidate's runtime executable is not a regular file",
        )
    libraries, library_files = _probe_shared_runtime_libraries(
        raw["shared_libraries"], raw["shared_library_coverage"]
    )
    return _PythonProbe(
        runtime_executable=str(runtime),
        runtime_digest=executable_file_digest(runtime),
        implementation=raw["implementation"],
        version=raw["version"],
        version_info=tuple(raw_version),
        cache_tag=raw["cache_tag"],
        shared_runtime_libraries=libraries,
        shared_runtime_library_coverage=raw["shared_library_coverage"],
        shared_runtime_library_files=library_files,
    )


def _parse_python_command(raw: str, *, label: str) -> tuple[str, ...]:
    try:
        parsed = tuple(shlex.split(raw, posix=os.name != "nt"))
    except ValueError as exc:
        raise BuildError(
            "builder.python_toolchain", f"{label} is not a valid command"
        ) from exc
    if os.name == "nt" and parsed:
        executable = parsed[0]
        if (
            len(executable) >= 2
            and executable[0] == executable[-1]
            and executable[0] in {'"', "'"}
        ):
            parsed = (executable[1:-1], *parsed[1:])
    if not parsed:
        raise BuildError("builder.python_toolchain", f"{label} is empty")
    return parsed


def _explicit_python_command(
    pinned_command: str | Sequence[str] | None,
    environment: Mapping[str, str],
) -> tuple[str, ...] | None:
    if pinned_command is not None:
        if isinstance(pinned_command, str):
            return _parse_python_command(pinned_command, label="pinned Python command")
        command = tuple(pinned_command)
        if not command or any(
            not isinstance(item, str) or not item for item in command
        ):
            raise BuildError(
                "builder.python_toolchain", "pinned Python command is invalid"
            )
        return command
    raw = environment.get("PYTHON", "").strip()
    return _parse_python_command(raw, label="PYTHON") if raw else None


def _python_candidates(
    environment: Mapping[str, str],
    explicit: tuple[str, ...] | None,
):
    if explicit is not None:
        yield explicit
        return
    path_value = environment.get("PATH", os.defpath)
    seen: set[str] = set()
    for directory in path_value.split(os.pathsep):
        search_directory = directory or os.curdir
        pattern = r"python3\.([0-9]+)" + (r"(?:\.exe)?" if os.name == "nt" else "")
        try:
            versioned = sorted(
                (
                    (int(match.group(1)), entry.name)
                    for entry in Path(search_directory).iterdir()
                    if (
                        match := re.fullmatch(
                            pattern,
                            entry.name,
                            re.IGNORECASE if os.name == "nt" else 0,
                        )
                    )
                ),
                reverse=True,
            )
        except OSError:
            versioned = []
        for name in ("python3", "python", *(name for _, name in versioned)):
            found = shutil.which(name, path=search_directory)
            if found is None:
                continue
            invocation = str(Path(os.path.abspath(found)))
            key = os.path.normcase(invocation)
            if key in seen:
                continue
            seen.add(key)
            yield (invocation,)


def _resolved_python_command(
    candidate: tuple[str, ...], environment: Mapping[str, str]
) -> tuple[tuple[str, ...], Path]:
    found = shutil.which(candidate[0], path=environment.get("PATH"))
    if found is None:
        raise BuildError(
            "builder.python_toolchain_unavailable",
            "Python command was not found on PATH",
        )
    invocation = Path(os.path.abspath(found))
    try:
        launcher = invocation.resolve(strict=True)
    except OSError as exc:
        raise BuildError(
            "builder.python_toolchain_unavailable",
            "Python launcher became unavailable during discovery",
        ) from exc
    if not launcher.is_file():
        raise BuildError(
            "builder.python_toolchain_unavailable",
            "Python launcher is not a regular file",
        )
    return (str(invocation), *candidate[1:]), launcher


def discover_python_toolchain(
    environment: Mapping[str, str] | None = None,
    *,
    pinned_command: str | Sequence[str] | None = None,
    minimum_version: tuple[int, ...] = (3, 11),
    required_version: tuple[int, ...] | None = None,
    timeout_seconds: float = DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
    stdout_limit_bytes: int = DEFAULT_PYTHON_STDOUT_LIMIT_BYTES,
    stderr_limit_bytes: int = DEFAULT_PYTHON_STDERR_LIMIT_BYTES,
) -> PythonToolchain:
    """Select an exact Python 3 command, honoring pins before ordered ``PATH``.

    A lifecycle caller uses ``pinned_command`` and ``required_version`` only after it
    has resolved those constraints from a Component or Flavor; this adapter does not
    parse specification prose. That command is authoritative. Otherwise a non-empty
    operator-provided ``PYTHON`` command is authoritative. With neither, each ``PATH``
    directory is considered in order: ``python3``, ``python``, then numerically
    descending ``python3.MINOR`` commands are probed within that directory.
    Invalid unpinned candidates are skipped; invalid explicit commands
    fail without fallback. The default minimum matches the framework and portable-
    Python Flavor requirement; callers may tighten it or provide an exact version
    prefix from a resolved pin.
    """

    configured = dict(os.environ if environment is None else environment)
    explicit = _explicit_python_command(pinned_command, configured)
    for label, constraint in (
        ("minimum", minimum_version),
        ("required", required_version),
    ):
        if constraint is not None and (
            not constraint
            or len(constraint) > 3
            or any(type(item) is not int or item < 0 for item in constraint)
            or constraint[0] != 3
        ):
            raise ValueError(
                f"{label} Python version must be a Python 3 version prefix"
            )
    last_error: BuildError | None = None
    for candidate in _python_candidates(configured, explicit):
        try:
            command, launcher = _resolved_python_command(candidate, configured)
            launcher_digest = executable_file_digest(launcher)
            probe = _probe_python_command(
                command,
                configured,
                timeout_seconds=timeout_seconds,
                stdout_limit_bytes=stdout_limit_bytes,
                stderr_limit_bytes=stderr_limit_bytes,
            )
            if probe.version_info[: len(minimum_version)] < minimum_version:
                raise BuildError(
                    "builder.python_version_unsupported",
                    "Python candidate is older than the required minimum version",
                )
            if (
                required_version is not None
                and probe.version_info[: len(required_version)] != required_version
            ):
                raise BuildError(
                    "builder.python_version_unsupported",
                    "Python candidate does not match the required version",
                )
            try:
                current_launcher = Path(command[0]).resolve(strict=True)
            except OSError as exc:
                raise BuildError(
                    "builder.python_toolchain_changed",
                    "Python launcher became unavailable during discovery",
                ) from exc
            if (
                current_launcher != launcher
                or executable_file_digest(current_launcher) != launcher_digest
            ):
                raise BuildError(
                    "builder.python_toolchain_changed",
                    "Python launcher changed during toolchain discovery",
                )
            return PythonToolchain(
                command=command,
                launcher_executable=str(launcher),
                launcher_digest=launcher_digest,
                runtime_executable=probe.runtime_executable,
                runtime_digest=probe.runtime_digest,
                implementation=probe.implementation,
                version=probe.version,
                version_info=probe.version_info,
                cache_tag=probe.cache_tag,
                shared_runtime_libraries=probe.shared_runtime_libraries,
                shared_runtime_library_coverage=probe.shared_runtime_library_coverage,
                shared_runtime_library_files=probe.shared_runtime_library_files,
            )
        except BuildError as exc:
            if explicit is not None:
                raise
            last_error = exc
    error = BuildError(
        "builder.python_toolchain_unavailable",
        "no supported Python 3 runtime was found through PYTHON or ordered PATH",
    )
    if last_error is not None:
        raise error from last_error
    raise error


# Linux process information root; a string, like the other /proc readers.
_PROC_ROOT = "/proc"
_SUBJECT_REPORT_PREFIX = b"literate-ai-python-execution-subject-v1:"
_SUBJECT_REPORT_LIMIT_BYTES = 4 * 1024 * 1024
_MAX_INTERPRETER_CONFIGURATION_BYTES = 64 * 1024
_SUBJECT_CHANGED = "builder.python_execution_subject_changed"
_SUBJECT_UNKNOWN = "builder.python_execution_subject_unknown"
_IMPORT_SYSTEM_LOADERS = frozenset({"BuiltinImporter", "FrozenImporter"})
# Why no observation is ever complete (corrections A and E of the reviewed design).
# Each is a known way the executed bytes or read data can differ from the record.
_STARTUP_SOURCE_SWAP_RESTORE = "startup-source-swap-restore"
_ALWAYS_INCOMPLETE = (
    # Mapped images are first observed after process start: temporal, not a lock.
    "mapped-image-temporal",
    # Non-executable file mappings are recorded by inode only; bytes are not bound.
    "non-executable-data-mappings",
    # Snapshots of the maps cannot show loader activity between them: code or data
    # mapped and unmapped again, or files opened and read but never mapped.
    "transient-loader-activity-between-snapshots",
    # Native code can read() files it never maps (ld.so.cache, /etc/localtime).
    "unmapped-native-file-reads",
)
_BYTECODE_CACHE_UNOBSERVED = "bytecode-cache-unobserved"
# Bytecode-cache states: an observed empty prefix, nothing observed, or (only
# under mediation) no bytecode-cache path is a key of the bound namespace, so
# the child can open none (an unlisted open is refused) and write none (a
# write open is refused).
_BYTECODE_CACHE_STATES = frozenset({"empty-prefix", "unobserved", "namespace-excluded"})
# The S1 residuals a MEDIATED subject closes (S4d; ADR 0079 and
# contracts/native_mediation.MEDIATED_SUBJECT_CLOSURES name the mechanism of
# each). Only for a subject whose mediation section is present and maps no
# data file; the unmediated subject keeps every residual.
_MEDIATED_CLOSED = frozenset(
    {
        "mapped-image-temporal",
        "non-executable-data-mappings",
        "transient-loader-activity-between-snapshots",
        "unmapped-native-file-reads",
    }
)

# Runs before any probe import. Everything it touches after the snapshot is builtin
# or already loaded, so the probe adds no file-backed module or mapping. An
# observed execution runs its own code after this report (the ready handshake).
_EXECUTION_SUBJECT_REPORT = r"""
import sys as _s
_r = []
for _n in sorted(_s.modules):
    _m = _s.modules[_n]
    _sp = getattr(_m, '__spec__', None)
    _ld = getattr(_sp, 'loader', None) if _sp is not None else getattr(
        _m, '__loader__', None)
    _r.append((_n, getattr(_sp, 'origin', None),
               _ld.__name__ if isinstance(_ld, type) else type(_ld).__name__,
               getattr(_sp, 'cached', None)))
import posix as _p
_st = {}
for _n, _o, _l, _c in _r:
    if (_l not in ('BuiltinImporter', 'FrozenImporter') and isinstance(_o, str)
            and _o.startswith('/')):
        try:
            _x = _p.stat(_o)
            _st[_n] = (_x.st_dev, _x.st_ino)
        except OSError:
            _st[_n] = None
def _names(v):
    return [getattr(x, '__qualname__', type(x).__name__) for x in v]
_f = {
    'base_exec_prefix': repr(_s.base_exec_prefix),
    'base_prefix': repr(_s.base_prefix),
    'byteorder': repr(_s.byteorder),
    'exec_prefix': repr(_s.exec_prefix),
    'executable': repr(_s.executable),
    'filesystem_encoding': repr(
        (_s.getfilesystemencoding(), _s.getfilesystemencodeerrors())),
    'flags': repr(_s.flags),
    'float_info': repr(_s.float_info),
    'hash_info': repr(_s.hash_info),
    'implementation': repr(
        (_s.implementation.name, _s.implementation.cache_tag)),
    'int_info': repr(_s.int_info),
    'maxsize': repr(_s.maxsize),
    'meta_path': repr(_names(_s.meta_path)),
    'path': repr(_s.path),
    'path_hooks': repr(_names(_s.path_hooks)),
    'platlibdir': repr(_s.platlibdir),
    'prefix': repr(_s.prefix),
    'pycache_prefix': repr(_s.pycache_prefix),
    'recursion_limit': repr(_s.getrecursionlimit()),
    'stdlib_dir': repr(getattr(_s, '_stdlib_dir', None)),
    'version': repr(_s.version),
}
_s.stdout.write('literate-ai-python-execution-subject-v1:' + repr(
    {'executable': _s.executable, 'facts': _f, 'modules': _r, 'stat': _st}
) + '\n')
_s.stdout.flush()
"""
# The probe child: the report, then it waits for the owner's release line.
_EXECUTION_SUBJECT_PROBE = _EXECUTION_SUBJECT_REPORT + "_s.stdin.readline()\n"


@dataclass(frozen=True, slots=True)
class PythonNativeImage:
    """A file-backed EXECUTABLE mapping, bound by inode and held-descriptor bytes."""

    path: str
    file: HeldFileIdentity


@dataclass(frozen=True, slots=True)
class PythonDataMapping:
    """A file-backed mapping with no executable segment: recorded, never covered.

    Executable-map equality says nothing about these bytes, nor about files
    native code reads without mapping them.
    """

    path: str
    device: int
    inode: int


@dataclass(frozen=True, slots=True)
class PythonStartupModule:
    """A module loaded from a file before any caller code ran."""

    name: str
    origin: str
    loader: str
    cached: str | None
    file: HeldFileIdentity


@dataclass(frozen=True, slots=True)
class PythonInterpreterConfiguration:
    """One ``pyvenv.cfg`` candidate: its exact bytes, or ``None`` when absent."""

    path: str
    content: bytes | None


_STARTUP_ARCHIVE_VARIABLE = "PYTHONPATH"
# The descriptor number is a host detail; the subject records this placeholder in
# its place, so two observations of the same archive are comparable.
_STARTUP_ARCHIVE_PLACEHOLDER = "<startup-archive>"
_STARTUP_ARCHIVE_LOADER = "zipimporter"
_MAX_STARTUP_ARCHIVE_BYTES = 16 * 1024 * 1024
_STARTUP_ARCHIVE_SEALS = ("F_SEAL_GROW", "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_WRITE")
_STARTUP_ARCHIVE_DATE = (1980, 1, 1, 0, 0, 0)


class SealedStartupArchive:
    """One STORED zip of startup sources in a sealed, owner-held memfd.

    Produced only by ``sealed_startup_archive``. The descriptor is sealed against
    write, shrink, grow and further seal changes, so its bytes cannot change
    while any process holds it. The owner closes it with ``close``.

    Closing is idempotent and retires the archive: it drops its descriptor
    BEFORE closing it, so no later call can reach a recycled descriptor number.
    Every later use of ``descriptor`` or ``path`` (and so every verification or
    observation) refuses with ``builder.python_execution_subject_unknown``
    without touching any descriptor.
    """

    __slots__ = ("_descriptor", "digest", "members", "size")

    def __init__(
        self,
        descriptor: int,
        size: int,
        digest: str,
        members: tuple[tuple[str, str], ...],
    ) -> None:
        if type(descriptor) is not int or descriptor < 0:
            raise ValueError("Startup archive descriptor must be a descriptor")
        if type(size) is not int or size <= 0:
            raise ValueError("Startup archive size must be positive")
        _require_digest(digest, "Startup archive digest")
        if not isinstance(members, tuple) or not members:
            raise ValueError("Startup archive members must be a non-empty tuple")
        for member, member_digest in members:
            _startup_archive_member(member)
            _require_digest(member_digest, "Startup archive member digest")
        names = [member for member, _digest in members]
        if names != sorted(set(names)):
            raise ValueError("Startup archive members must be unique and sorted")
        self._descriptor: int | None = descriptor
        self.size = size
        self.digest = digest
        self.members = members

    def __repr__(self) -> str:
        state = "closed" if self._descriptor is None else str(self._descriptor)
        return f"SealedStartupArchive(descriptor={state}, digest={self.digest!r})"

    @property
    def closed(self) -> bool:
        return self._descriptor is None

    @property
    def descriptor(self) -> int:
        """The owned descriptor; refuses once the archive is closed."""

        if self._descriptor is None:
            raise BuildError(_SUBJECT_UNKNOWN, "Startup archive is closed")
        return self._descriptor

    @property
    def path(self) -> str:
        """The child's path to the inherited descriptor (the same number)."""

        return f"/proc/self/fd/{self.descriptor}"

    def close(self) -> None:
        """Close once; every later call is a no-op that touches no descriptor."""

        descriptor, self._descriptor = self._descriptor, None
        if descriptor is not None:
            os.close(descriptor)

    def __enter__(self) -> SealedStartupArchive:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@dataclass(frozen=True, slots=True)
class PythonStartupArchive:
    """The sealed archive a subject's startup modules were all loaded from.

    ``modules`` names each startup module and the archive member it came from.
    No descriptor number or host path is recorded.
    """

    digest: str
    size: int
    members: tuple[tuple[str, str], ...]
    modules: tuple[tuple[str, str], ...]


def _startup_archive_member(member: object) -> str:
    if (
        not isinstance(member, str)
        or not member.isascii()
        or not member.endswith(".py")
        or member.startswith("/")
        or any(part in {"", ".", ".."} for part in member.split("/"))
        or "\\" in member
    ):
        raise ValueError("Startup archive members must be relative .py paths")
    return member


def _startup_archive_sealing():
    """``(fcntl, required seal mask)``, or None where sealed memfds are absent."""

    if not sys.platform.startswith("linux"):
        return None
    if not hasattr(os, "memfd_create") or not hasattr(os, "MFD_ALLOW_SEALING"):
        return None
    try:
        import fcntl
    except ImportError:
        return None
    if any(
        not hasattr(fcntl, name)
        for name in ("F_ADD_SEALS", "F_GET_SEALS", *_STARTUP_ARCHIVE_SEALS)
    ):
        return None
    mask = 0
    for name in _STARTUP_ARCHIVE_SEALS:
        mask |= getattr(fcntl, name)
    return fcntl, mask


def _startup_archive_bytes(sources: tuple[tuple[str, bytes], ...]) -> bytes:
    """Deterministic STORED zip: fixed order, date, mode and creator."""

    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for member, content in sources:
            info = zipfile.ZipInfo(member, _STARTUP_ARCHIVE_DATE)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def sealed_startup_archive(
    held_sources: Mapping[str, bytes],
) -> SealedStartupArchive | PythonExecutionSubjectUnsupported:
    """Write exactly ``held_sources`` as a STORED zip into a sealed memfd.

    ``held_sources`` maps archive members (``encodings/__init__.py``) to the exact
    bytes the caller already holds; nothing is read from disk here. The memfd is
    created with ``MFD_ALLOW_SEALING`` and sealed with WRITE, SHRINK, GROW and
    SEAL, then read back and compared. A host without sealed memfds returns
    ``PythonExecutionSubjectUnsupported`` (Unknown to a consumer). It publishes
    nothing and claims no coverage.
    """

    import errno

    if not isinstance(held_sources, Mapping) or not held_sources:
        raise ValueError("Startup archive needs at least one held source")
    sources = []
    for member, content in sorted(held_sources.items()):
        _startup_archive_member(member)
        if type(content) is not bytes:
            raise ValueError("Startup archive sources must be exact bytes")
        sources.append((member, content))
    if sum(len(content) for _member, content in sources) > _MAX_STARTUP_ARCHIVE_BYTES:
        raise ValueError("Startup archive sources exceed their size budget")
    sealing = _startup_archive_sealing()
    if sealing is None:
        return PythonExecutionSubjectUnsupported("startup-archive-sealing-unavailable")
    fcntl, mask = sealing
    content = _startup_archive_bytes(tuple(sources))
    if len(content) > _MAX_STARTUP_ARCHIVE_BYTES:
        raise ValueError("Startup archive exceeds its size budget")
    try:
        descriptor = os.memfd_create(
            "literate-ai-startup-archive", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
        )
    except OSError as exc:
        if exc.errno in {errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP}:
            return PythonExecutionSubjectUnsupported(
                "startup-archive-sealing-unavailable"
            )
        raise BuildError(_SUBJECT_UNKNOWN, "Startup archive memfd failed") from exc
    try:
        written = 0
        while written < len(content):
            written += os.write(descriptor, content[written:])
        fcntl.fcntl(descriptor, fcntl.F_ADD_SEALS, mask)
        archive = SealedStartupArchive(
            descriptor=descriptor,
            size=len(content),
            digest=f"sha256:{hashlib.sha256(content).hexdigest()}",
            members=tuple(
                (member, f"sha256:{hashlib.sha256(source).hexdigest()}")
                for member, source in sources
            ),
        )
        _require_startup_archive(archive)
    except OSError as exc:
        os.close(descriptor)
        if exc.errno in {errno.EINVAL, errno.EOPNOTSUPP}:
            return PythonExecutionSubjectUnsupported(
                "startup-archive-sealing-unavailable"
            )
        raise BuildError(_SUBJECT_UNKNOWN, "Startup archive could not seal") from exc
    except BaseException:
        os.close(descriptor)
        raise
    return archive


def _require_startup_archive(
    archive: SealedStartupArchive, pid: int | None = None
) -> None:
    """Fail Unknown unless the owner's memfd is sealed, exact, and the child's.

    With ``pid`` the child's ``/proc/<pid>/fd/<n>`` must name the same inode
    (device and inode) as the owner's descriptor.
    """

    if type(archive) is not SealedStartupArchive:
        raise TypeError("startup archive must come from sealed_startup_archive")
    # A closed archive refuses here, before any descriptor is touched.
    descriptor = archive.descriptor
    sealing = _startup_archive_sealing()
    if sealing is None:
        raise BuildError(_SUBJECT_UNKNOWN, "Startup archive sealing is unavailable")
    fcntl, mask = sealing
    try:
        owned = os.fstat(descriptor)
        seals = fcntl.fcntl(descriptor, fcntl.F_GET_SEALS)
        content = _read_at(descriptor, archive.size + 1, 0)
    except OSError as exc:
        raise BuildError(_SUBJECT_UNKNOWN, "Startup archive is unreadable") from exc
    if seals & mask != mask:
        raise BuildError(_SUBJECT_UNKNOWN, "Startup archive is not sealed")
    if (
        not stat.S_ISREG(owned.st_mode)
        or owned.st_size != archive.size
        or len(content) != archive.size
        or f"sha256:{hashlib.sha256(content).hexdigest()}" != archive.digest
    ):
        raise BuildError(_SUBJECT_UNKNOWN, "Startup archive bytes differ")
    if pid is None:
        return
    try:
        inherited = os.stat(os.path.join(_PROC_ROOT, str(pid), "fd", str(descriptor)))
    except OSError as exc:
        raise BuildError(
            _SUBJECT_UNKNOWN, "Probe child startup archive descriptor is unreadable"
        ) from exc
    if (inherited.st_dev, inherited.st_ino) != (owned.st_dev, owned.st_ino):
        raise BuildError(
            _SUBJECT_UNKNOWN, "Probe child startup archive descriptor was replaced"
        )


@dataclass(frozen=True, slots=True)
class PythonMediation:
    """The semantic projection of one mediated child (S4d-2b).

    Identities of the reviewed policy, the bound namespace, the launch (stdin
    as an exchange; frames are bound in the witness transcript) and the bound
    kernel inputs; the running loader and every executable image as namespace
    keys with their sealed digests and sizes (several ranges of one image are
    one key); the image history (every key ever mapped executable); and data
    mappings by key. Physical descriptors, memfd inodes and addresses are
    custody only and never appear here.
    """

    policy: str
    namespace: str
    launch: str
    kernel_inputs: str
    loader: str
    images: tuple[tuple[str, str, int], ...]
    history: tuple[str, ...]
    data: tuple[str, ...]
    # The zero-child input projection this child agreed with (S4d-3a), or None
    # for an observation made without one.
    projection: str | None = None


@dataclass(frozen=True, slots=True)
class PythonExecutionSubjectUnsupported:
    """This host cannot observe the subject; a consumer treats it as Unknown."""

    reason: str

    @property
    def complete(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class PythonExecutionSubject:
    """An observation of what one probe child mapped and loaded at startup.

    Mapped-native identity (``native_images``) is kept apart from external data
    (``data_mappings``, and unmapped native reads, which an unmediated child
    does not observe at all). It is never complete: ``residuals`` names every
    known gap, including a startup source swapped and restored between the
    child's read and its stat, which no part of this observation can detect.
    A mediated subject (``mediation`` present, no data file mapped) closes the
    S1 residuals the mediation policy names in ``MEDIATED_SUBJECT_CLOSURES``;
    its run keeps ``kernel-provided-inputs`` open. It is an observation, not a
    coverage claim, and grants no reuse.
    """

    toolchain_identity: str
    flags: tuple[str, ...]
    environment_identity: str
    native_images: tuple[PythonNativeImage, ...]
    data_mappings: tuple[PythonDataMapping, ...]
    startup_modules: tuple[PythonStartupModule, ...]
    import_system_modules: tuple[tuple[str, str], ...]
    interpreter_configuration: tuple[PythonInterpreterConfiguration, ...]
    runtime_facts: tuple[tuple[str, str], ...]
    bytecode_cache: str
    startup_archive: PythonStartupArchive | None = None
    mediation: PythonMediation | None = None
    residuals: tuple[str, ...] = field(init=False)
    observation_identity: str = field(init=False)

    def __post_init__(self) -> None:
        if self.bytecode_cache not in _BYTECODE_CACHE_STATES:
            raise ValueError("Python execution subject bytecode cache is invalid")
        if self.bytecode_cache == "namespace-excluded" and self.mediation is None:
            raise ValueError(
                "Python execution subject bytecode exclusion needs mediation"
            )
        residuals = list(_ALWAYS_INCOMPLETE)
        if (
            self.mediation is not None
            and not self.mediation.data
            and not self.data_mappings
            and not self.native_images
        ):
            # Every byte the mediated child can read or map is a sealed copy
            # bound into the namespace identity, and every executable mapping
            # is in the supervisor's history (MEDIATED_SUBJECT_CLOSURES).
            residuals = [item for item in residuals if item not in _MEDIATED_CLOSED]
        if self.startup_modules:
            residuals.append(_STARTUP_SOURCE_SWAP_RESTORE)
        if self.bytecode_cache not in {"empty-prefix", "namespace-excluded"}:
            residuals.append(_BYTECODE_CACHE_UNOBSERVED)
        object.__setattr__(self, "residuals", tuple(sorted(residuals)))
        object.__setattr__(
            self, "observation_identity", _subject_identity(self._sections())
        )

    @property
    def complete(self) -> bool:
        """Always false: see ``residuals``."""

        return False

    def _sections(self) -> tuple[tuple[str, object], ...]:
        sections = (
            ("native-images", self.native_images),
            ("startup-modules", self.startup_modules),
            ("interpreter-configuration", self.interpreter_configuration),
            ("runtime-facts", self.runtime_facts),
            ("import-system-modules", self.import_system_modules),
            ("data-mappings", self.data_mappings),
            ("bytecode-cache", self.bytecode_cache),
            ("flags", self.flags),
            ("environment", self.environment_identity),
            ("toolchain", self.toolchain_identity),
        )
        # Present only with an archive, so subjects observed without one keep
        # their existing identity.
        if self.startup_archive is not None:
            sections += (("startup-archive", self.startup_archive),)
        if self.mediation is not None:
            sections += (("mediation", self.mediation),)
        return sections

    def require_matches(self, expected: PythonExecutionSubject) -> None:
        """Fail closed unless every observed section equals ``expected``.

        Equality is not coverage: both observations share the same residuals.
        """

        if type(expected) is not PythonExecutionSubject:
            raise TypeError("Python execution subject comparison needs a subject")
        if (self.startup_archive is None) != (expected.startup_archive is None):
            raise BuildError(
                _SUBJECT_CHANGED,
                "Python execution subject startup-archive differ from the expected "
                "observation",
            )
        if (self.mediation is None) != (expected.mediation is None):
            raise BuildError(
                _SUBJECT_CHANGED,
                "Python execution subject mediation differ from the expected "
                "observation",
            )
        for (name, current), (_name, original) in zip(
            self._sections(), expected._sections(), strict=True
        ):
            if current != original:
                raise BuildError(
                    _SUBJECT_CHANGED,
                    f"Python execution subject {name} differ from the expected "
                    "observation",
                )


def subject_observation_payload(
    sections: tuple[tuple[str, object], ...],
) -> dict[str, object]:
    """EXACTLY the object ``_subject_identity`` hashes (S4d item 3).

    Published in a mediated S as ``subject_sections`` so a zero-child consumer
    can recompute ``subject_observation`` and check each section.
    """

    def encode(value: object) -> object:
        if isinstance(value, bytes):
            return {"sha256": hashlib.sha256(value).hexdigest()}
        if isinstance(value, tuple):
            return [encode(item) for item in value]
        if hasattr(value, "__dataclass_fields__"):
            return {
                name: encode(getattr(value, name))
                for name in value.__dataclass_fields__
            }
        return value

    return {
        "schema": "literate-ai/python-execution-subject-observation@1",
        "sections": [[name, encode(value)] for name, value in sections],
    }


def subject_observation_identity(payload: dict[str, object]) -> str:
    """The identity of a ``subject_observation_payload`` (sorted, compact JSON)."""

    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _subject_identity(sections: tuple[tuple[str, object], ...]) -> str:
    return subject_observation_identity(subject_observation_payload(sections))


def _process_maps_supported() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        return os.path.isfile(os.path.join(_PROC_ROOT, "self", "maps"))
    except OSError:
        return False


def _read_process_maps(pid: int) -> str:
    try:
        raw = Path(os.path.join(_PROC_ROOT, str(pid), "maps")).read_bytes()
    except OSError as exc:
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child maps are unreadable") from exc
    return raw.decode("utf-8", "surrogateescape")


def _classify_maps(
    text: str,
) -> tuple[dict[tuple[int, int], str], dict[tuple[int, int], str]]:
    """Split file-backed mappings into executable images and data-only files."""

    executable: dict[tuple[int, int], str] = {}
    data: dict[tuple[int, int], str] = {}
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            raise BuildError(_SUBJECT_UNKNOWN, "Probe child maps are malformed")
        if len(parts) == 5 or parts[4] == "0" or not parts[5].startswith("/"):
            continue
        path = parts[5]
        if path.endswith(" (deleted)"):
            raise BuildError(
                _SUBJECT_UNKNOWN, "Probe child maps a deleted or anonymous file"
            )
        try:
            major, minor = parts[3].split(":")
            key = (os.makedev(int(major, 16), int(minor, 16)), int(parts[4]))
        except ValueError as exc:
            raise BuildError(
                _SUBJECT_UNKNOWN, "Probe child maps are malformed"
            ) from exc
        target = executable if "x" in parts[1] else data
        if target.setdefault(key, path) != path:
            raise BuildError(
                _SUBJECT_UNKNOWN, "One mapped inode appears under two paths"
            )
    for key, path in executable.items():
        if data.pop(key, path) != path:
            raise BuildError(
                _SUBJECT_UNKNOWN, "One mapped inode appears under two paths"
            )
    return executable, data


def _execution_subject_flags(flags: Sequence[str]) -> tuple[str, ...]:
    if isinstance(flags, str):
        raise ValueError("Python execution subject flags must be a sequence")
    values = tuple(flags)
    pending_value = False
    for item in values:
        if not isinstance(item, str) or not item:
            raise ValueError("Python execution subject flags must be strings")
        if pending_value:
            pending_value = False
        elif item in {"-X", "-W", "--check-hash-based-pycs"}:
            pending_value = True
        elif item.startswith(("-X", "-W")):
            continue
        elif len(item) != 2 or item[0] != "-" or item[1] in "-cmXW":
            raise ValueError(
                "Python execution subject flags must be interpreter options only"
            )
    if pending_value:
        raise ValueError("Python execution subject flag is missing its value")
    return values


def _pycache_prefix(flags: tuple[str, ...]) -> Path | None:
    selected = None
    for index, item in enumerate(flags):
        value = None
        if item == "-X" and index + 1 < len(flags):
            value = flags[index + 1]
        elif item.startswith("-X") and item != "-X":
            value = item[2:]
        if value is not None and value.startswith("pycache_prefix="):
            selected = value.removeprefix("pycache_prefix=")
    return Path(selected) if selected else None


def _require_empty_directory(path: Path, code: str) -> None:
    try:
        value = os.lstat(path)
        empty = stat.S_ISDIR(value.st_mode) and not os.listdir(path)
    except OSError as exc:
        raise BuildError(code, "Bytecode cache prefix is unavailable") from exc
    if not empty:
        raise BuildError(code, "Bytecode cache prefix is not an empty directory")


class _ChildChannel:
    """Bounded line reads and payload writes to one observed child.

    Every wait is bounded by the observation's monotonic deadline. Captured
    stderr (observed executions only) is drained alongside, never unbounded.
    """

    def __init__(self, process, deadline: float, *, stderr_limit: int | None):
        self._process = process
        self._deadline = deadline
        self._stdout = b""
        self._stdout_open = True
        self._stderr_open = stderr_limit is not None
        self._stderr_limit = stderr_limit or 0
        self.stderr = b""
        if process.stdin is not None:
            os.set_blocking(process.stdin.fileno(), False)

    def _step(
        self,
        writing: memoryview | None,
        *,
        timeout: str,
        closed: str | None,
        limit: int,
        too_large: str = "Observed child output is too large",
    ) -> int:
        import selectors

        sources = []
        if self._stdout_open:
            sources.append((self._process.stdout.fileno(), "stdout"))
        if self._stderr_open:
            sources.append((self._process.stderr.fileno(), "stderr"))
        with selectors.DefaultSelector() as selector:
            for descriptor, name in sources:
                selector.register(descriptor, selectors.EVENT_READ, name)
            if writing is not None:
                selector.register(
                    self._process.stdin.fileno(), selectors.EVENT_WRITE, "stdin"
                )
            remaining = self._deadline - time.monotonic()
            if remaining <= 0 or (not sources and writing is None):
                raise BuildError(_SUBJECT_UNKNOWN, timeout)
            events = selector.select(remaining)
        if not events:
            raise BuildError(_SUBJECT_UNKNOWN, timeout)
        written = 0
        for key, _mask in events:
            if key.data == "stdin":
                try:
                    written = os.write(key.fd, writing[:65536])
                except BlockingIOError:
                    written = 0
                except OSError as exc:
                    raise BuildError(
                        _SUBJECT_UNKNOWN, "Observed child stopped reading its input"
                    ) from exc
                continue
            chunk = os.read(key.fd, 65536)
            if key.data == "stdout":
                if not chunk:
                    self._stdout_open = False
                    if closed is not None:
                        raise BuildError(_SUBJECT_UNKNOWN, closed)
                self._stdout += chunk
                if len(self._stdout) > limit:
                    raise BuildError(_SUBJECT_UNKNOWN, too_large)
            else:
                if not chunk:
                    self._stderr_open = False
                self.stderr += chunk
                if len(self.stderr) > self._stderr_limit:
                    raise BuildError(_SUBJECT_UNKNOWN, "Observed child wrote to stderr")
        return written

    def read_line(
        self, *, timeout: str, closed: str, too_large: str, limit: int
    ) -> bytes:
        while b"\n" not in self._stdout:
            self._step(
                None, timeout=timeout, closed=closed, limit=limit, too_large=too_large
            )
        line, self._stdout = self._stdout.split(b"\n", 1)
        if len(line) > limit:
            raise BuildError(_SUBJECT_UNKNOWN, too_large)
        return line

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = self._step(
                view,
                timeout="Observed child did not read its input in time",
                closed="Observed child closed its output early",
                limit=_SUBJECT_REPORT_LIMIT_BYTES,
            )
            view = view[written:]

    def drain(self) -> bytes:
        """Read until both streams close; return any stdout left unread."""

        while self._stdout_open or self._stderr_open:
            self._step(
                None,
                timeout="Observed child output did not close",
                closed=None,
                limit=_SUBJECT_REPORT_LIMIT_BYTES,
            )
        return self._stdout


def _parse_subject_report(line: bytes) -> dict[str, object]:
    import ast

    if not line.startswith(_SUBJECT_REPORT_PREFIX):
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child report is not recognized")
    try:
        report = ast.literal_eval(
            line.removeprefix(_SUBJECT_REPORT_PREFIX).decode("utf-8")
        )
    except (ValueError, SyntaxError, UnicodeError, MemoryError) as exc:
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child report is invalid") from exc
    if (
        not isinstance(report, dict)
        or set(report) != {"executable", "facts", "modules", "stat"}
        or not isinstance(report["executable"], str)
        or not isinstance(report["facts"], dict)
        or not isinstance(report["modules"], list)
        or not isinstance(report["stat"], dict)
        or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in report["facts"].items()
        )
        or any(
            not isinstance(item, tuple)
            or len(item) != 4
            or not isinstance(item[0], str)
            or not isinstance(item[2], str)
            or not (item[1] is None or isinstance(item[1], str))
            or not (item[3] is None or isinstance(item[3], str))
            for item in report["modules"]
        )
    ):
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child report is incomplete")
    return report


class _HeldFiles:
    """The owner's descriptors for one observation; rechecked, then closed.

    Every digest is bounded by a per-file size budget and the observation's
    deadline, checked before each chunk.
    """

    def __init__(self, deadline: float) -> None:
        self._deadline = deadline
        self._held: list[tuple[int, HeldFileIdentity, int]] = []

    def hold(
        self, path: str, maximum_bytes: int = DEFAULT_HELD_FILE_LIMIT_BYTES
    ) -> HeldFileIdentity:
        descriptor = open_held_file(path)
        try:
            identity = held_descriptor_digest(
                descriptor, maximum_bytes=maximum_bytes, deadline=self._deadline
            )
        except BaseException:
            os.close(descriptor)
            raise
        self._held.append((descriptor, identity, maximum_bytes))
        return identity

    def content(self, identity: HeldFileIdentity) -> bytes:
        for descriptor, held, maximum_bytes in self._held:
            if held is identity:
                content = _read_at(descriptor, identity.size + 1, 0)
                held_descriptor_digest(
                    descriptor,
                    identity,
                    maximum_bytes=maximum_bytes,
                    deadline=self._deadline,
                )
                if len(content) != identity.size:
                    raise BuildError("builder.held_file_changed", "Held file changed")
                return content
        raise ValueError("identity is not held by this observation")

    def require_unchanged(self) -> None:
        for descriptor, identity, maximum_bytes in self._held:
            held_descriptor_digest(
                descriptor,
                identity,
                maximum_bytes=maximum_bytes,
                deadline=self._deadline,
            )

    def close(self) -> None:
        while self._held:
            descriptor, _identity, _maximum = self._held.pop()
            os.close(descriptor)


def _interpreter_configuration(
    held: _HeldFiles, executable: str
) -> tuple[PythonInterpreterConfiguration, ...]:
    if not executable or not os.path.isabs(executable):
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child executable is not absolute")
    invocation = Path(executable)
    recorded = []
    for candidate in (invocation.parent, invocation.parent.parent):
        path = candidate / "pyvenv.cfg"
        try:
            # Capped BEFORE any byte is digested.
            identity = held.hold(str(path), _MAX_INTERPRETER_CONFIGURATION_BYTES)
        except BuildError as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                recorded.append(PythonInterpreterConfiguration(str(path), None))
                continue
            raise
        recorded.append(
            PythonInterpreterConfiguration(str(path), held.content(identity))
        )
    return tuple(recorded)


_SUBJECT_REAP_SECONDS = 5.0


def _reap_subject_process(process) -> None:
    """Bounded wait for the killed root; never block on a surviving descendant."""

    import subprocess

    for _attempt in range(2):
        try:
            process.wait(timeout=_SUBJECT_REAP_SECONDS)
            return
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                process.kill()


def _observe_execution_subject(
    toolchain: PythonToolchain,
    flags: Sequence[str],
    environment: Mapping[str, str],
    *,
    cwd: Path | None,
    timeout_seconds: float,
    startup_archive: SealedStartupArchive | None = None,
    direct_runtime: bool = False,
) -> PythonExecutionSubject | PythonExecutionSubjectUnsupported:
    """The probe: the core with no exchange; the child is released at ready."""

    if type(timeout_seconds) not in (int, float) or timeout_seconds <= 0:
        raise ValueError("Python execution subject timeout must be positive")
    subject, _exchange = _observe_child(
        toolchain,
        flags,
        environment,
        _EXECUTION_SUBJECT_PROBE,
        cwd=cwd,
        deadline_seconds=timeout_seconds,
        startup_archive=startup_archive,
        direct_runtime=direct_runtime,
        exchange=None,
    )
    return subject


@dataclass(frozen=True, slots=True)
class ObservedPythonExecution:
    """One child observed at ready and at result, with its result line.

    ``subject`` was observed at ready, before the child received its payload;
    at result the child's maps were unchanged and every held image, startup
    archive and configuration was unchanged before it was released. ``journal``
    holds the exact ready and result lines, with the archive descriptor number
    replaced by a placeholder; it is diagnostic. The subject stays incomplete.
    """

    subject: PythonExecutionSubject
    result: bytes
    journal: tuple[bytes, bytes]
    # A mediated observation's live witness (``MediationWitness``), issued for
    # ``subject.observation_identity`` under the caller's authority. It is
    # evidence only for that authority's ``verify``; it closes nothing.
    mediation_witness: object = None


def _observe_child(
    toolchain: PythonToolchain,
    flags: Sequence[str],
    environment: Mapping[str, str],
    code: str,
    *,
    cwd: Path | None,
    deadline_seconds: float,
    startup_archive: SealedStartupArchive | None,
    direct_runtime: bool,
    exchange: tuple[bytes, bytes, int, int] | None,
) -> tuple[
    PythonExecutionSubject | PythonExecutionSubjectUnsupported,
    tuple[bytes, bytes, bytes] | None,
]:
    """The shared observation core for one child of ``toolchain``.

    The child runs ``code``, which begins with the subject report: the ready
    handshake. While it waits the owner snapshots its maps and executable, holds
    every executable image, startup source, archive and configuration, and
    compares the runtime with the toolchain. With ``exchange`` (payload, result
    prefix, result limit, stderr limit) the owner then writes the payload, reads
    one result line (the result handshake), requires the maps to be unchanged
    and everything held to be unchanged, and only then releases the child, which
    must exit 0 with no stderr and no further output.
    """

    import subprocess

    from literate_ai.adapters._processes import (
        create_process_tree_ownership,
        terminate_process_tree,
    )

    selected = _execution_subject_flags(flags)
    if not isinstance(environment, Mapping) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in environment.items()
    ):
        raise ValueError("Python execution subject environment must map strings")
    configured = dict(environment)
    if startup_archive is not None:
        if type(startup_archive) is not SealedStartupArchive:
            raise TypeError("startup archive must come from sealed_startup_archive")
        if _STARTUP_ARCHIVE_VARIABLE in configured:
            raise ValueError(
                "Python execution subject environment cannot set PYTHONPATH "
                "beside a startup archive"
            )
    if not _process_maps_supported():
        return PythonExecutionSubjectUnsupported("process-maps-unavailable"), None
    child_environment = dict(configured)
    pass_fds: tuple[int, ...] = ()
    if startup_archive is not None:
        _require_startup_archive(startup_archive)
        child_environment[_STARTUP_ARCHIVE_VARIABLE] = startup_archive.path
        # The recorded environment names the archive, never its descriptor number.
        configured[_STARTUP_ARCHIVE_VARIABLE] = _STARTUP_ARCHIVE_PLACEHOLDER
        pass_fds = (startup_archive.descriptor,)
    prefix = _pycache_prefix(selected)
    if prefix is not None:
        _require_empty_directory(prefix, _SUBJECT_UNKNOWN)
    if deadline_seconds <= 0:
        raise BuildError(_SUBJECT_UNKNOWN, "Observation deadline already expired")
    deadline = time.monotonic() + deadline_seconds
    launcher = (toolchain.runtime_executable,) if direct_runtime else toolchain.command
    held = _HeldFiles(deadline)
    # The existing process-tree owner: a new session on POSIX (killpg reaches
    # every descendant that did not leave it) and a kill-on-close Job on Windows.
    ownership = create_process_tree_ownership()
    try:
        process = subprocess.Popen(
            [*launcher, *selected, "-c", code],
            env=child_environment,
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL if exchange is None else subprocess.PIPE,
            close_fds=True,
            pass_fds=pass_fds,
            **ownership.popen_options,
        )
    except OSError as exc:
        ownership.release()
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child could not start") from exc
    ownership.bind(process.pid)
    exchanged = None
    try:
        channel = _ChildChannel(
            process, deadline, stderr_limit=None if exchange is None else exchange[3]
        )
        ready = channel.read_line(
            timeout="Probe child did not become ready",
            closed="Probe child exited before ready",
            too_large="Probe child report is too large",
            limit=_SUBJECT_REPORT_LIMIT_BYTES,
        )
        report = _parse_subject_report(ready)
        maps = _classify_maps(_read_process_maps(process.pid))
        executable, data = maps
        try:
            running = os.stat(os.path.join(_PROC_ROOT, str(process.pid), "exe"))
        except OSError as exc:
            raise BuildError(
                _SUBJECT_UNKNOWN, "Probe child executable is unreadable"
            ) from exc
        if (running.st_dev, running.st_ino) not in executable:
            raise BuildError(
                _SUBJECT_UNKNOWN, "Probe child executable is not an observed image"
            )
        images = []
        runtime_image = None
        for key, path in sorted(executable.items(), key=lambda item: item[1]):
            identity = held.hold(path)
            if (identity.device, identity.inode) != key:
                raise BuildError(
                    _SUBJECT_CHANGED, f"Mapped image is not the file at {path}"
                )
            images.append(PythonNativeImage(path, identity))
            if key == (running.st_dev, running.st_ino):
                runtime_image = images[-1]
        startup = []
        import_system = []
        archived = []
        for name, origin, loader, cached in report["modules"]:
            if loader in _IMPORT_SYSTEM_LOADERS:
                import_system.append((name, loader))
                continue
            if name == "__main__" and origin is None:
                continue
            if startup_archive is not None:
                archived.append(
                    _archived_startup_module(startup_archive, name, origin, loader)
                )
                continue
            observed = report["stat"].get(name)
            if (
                origin is None
                or not origin.startswith("/")
                or not isinstance(observed, tuple)
                or len(observed) != 2
            ):
                raise BuildError(
                    _SUBJECT_UNKNOWN, f"Startup module {name} has no file identity"
                )
            identity = held.hold(origin, _MAX_STARTUP_SOURCE_BYTES)
            if (identity.device, identity.inode) != observed:
                raise BuildError(
                    _SUBJECT_CHANGED, f"Startup module {name} file was replaced"
                )
            startup.append(PythonStartupModule(name, origin, loader, cached, identity))
        configuration = _interpreter_configuration(held, report["executable"])
        if startup_archive is not None:
            _require_startup_archive(startup_archive, process.pid)
        # Everything is held: the maps must not have moved, nor any held inode.
        if _classify_maps(_read_process_maps(process.pid)) != maps:
            raise BuildError(_SUBJECT_CHANGED, "Probe child mappings changed")
        held.require_unchanged()
        # The runtime is compared at ready, before the child receives anything.
        _require_toolchain_runtime(toolchain, runtime_image, images)
        if exchange is not None:
            payload, result_prefix, result_limit, _stderr_limit = exchange
            channel.write(payload)
            result = channel.read_line(
                timeout="Observed child did not report its result",
                closed="Observed child exited before its result",
                too_large="Observed child result is too large",
                limit=result_limit,
            )
            if not result.startswith(result_prefix):
                raise BuildError(
                    _SUBJECT_UNKNOWN, "Observed child result is not recognized"
                )
            # The result handshake: the same child, still waiting, unchanged.
            if _classify_maps(_read_process_maps(process.pid)) != maps:
                raise BuildError(_SUBJECT_CHANGED, "Observed child mappings changed")
            held.require_unchanged()
            if startup_archive is not None:
                _require_startup_archive(startup_archive, process.pid)
            exchanged = (ready, result, result.removeprefix(result_prefix))
        try:
            channel.write(b"\n")
            process.stdin.close()
            returncode = process.wait(max(deadline - time.monotonic(), 0.001))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BuildError(_SUBJECT_UNKNOWN, "Probe child did not finish") from exc
        if returncode != 0:
            raise BuildError(_SUBJECT_UNKNOWN, "Probe child failed")
        if exchange is not None:
            # End the tree first so an inherited pipe in a descendant cannot hold
            # the drain open; then every remaining byte must be absent.
            terminate_process_tree(
                process, environment=child_environment, ownership=ownership
            )
        if exchange is not None and (channel.drain() or channel.stderr):
            raise BuildError(_SUBJECT_UNKNOWN, "Observed child wrote unexpected output")
        if prefix is not None:
            _require_empty_directory(prefix, _SUBJECT_CHANGED)
        held.require_unchanged()
        if startup_archive is not None:
            _require_startup_archive(startup_archive)
    except BuildError as exc:
        if exc.code in {_SUBJECT_CHANGED, _SUBJECT_UNKNOWN}:
            raise
        code = (
            _SUBJECT_CHANGED
            if exc.code == "builder.held_file_changed"
            else _SUBJECT_UNKNOWN
        )
        raise BuildError(code, "Python execution subject is not observable") from exc
    finally:
        try:
            # Always end the whole tree, also after a clean exit: startup code may
            # have left descendants behind. The wait afterwards is bounded.
            terminate_process_tree(
                process, environment=child_environment, ownership=ownership
            )
            _reap_subject_process(process)
        finally:
            ownership.release()
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and not stream.closed:
                    with contextlib.suppress(OSError):
                        stream.close()
            held.close()
    subject = PythonExecutionSubject(
        toolchain_identity=toolchain.identity,
        flags=selected,
        environment_identity=_subject_identity(
            (("environment", tuple(sorted(configured.items()))),)
        ),
        native_images=tuple(images),
        data_mappings=tuple(
            PythonDataMapping(path, device, inode)
            for (device, inode), path in sorted(data.items(), key=lambda i: i[1])
        ),
        startup_modules=tuple(startup),
        import_system_modules=tuple(import_system),
        interpreter_configuration=configuration,
        runtime_facts=_runtime_facts(report["facts"], startup_archive),
        bytecode_cache="unobserved" if prefix is None else "empty-prefix",
        startup_archive=(
            None
            if startup_archive is None
            else PythonStartupArchive(
                digest=startup_archive.digest,
                size=startup_archive.size,
                members=startup_archive.members,
                modules=tuple(archived),
            )
        ),
    )
    if exchanged is None:
        return subject, None
    ready, result, value = exchanged
    if startup_archive is not None:
        ready = ready.replace(
            startup_archive.path.encode("ascii"),
            _STARTUP_ARCHIVE_PLACEHOLDER.encode("ascii"),
        )
    return subject, (ready, result, value)


def _require_toolchain_runtime(
    toolchain: PythonToolchain,
    runtime_image: PythonNativeImage | None,
    images: Sequence[PythonNativeImage],
) -> None:
    if runtime_image is None or (
        runtime_image.path,
        runtime_image.file.digest,
    ) != (toolchain.runtime_executable, toolchain.runtime_digest):
        raise BuildError(
            _SUBJECT_CHANGED, "Probe child runtime differs from the toolchain"
        )
    shared = tuple(
        image for image in images if Path(image.path).name.startswith("libpython")
    )
    if (
        tuple((image.path, image.file.digest) for image in shared)
        != toolchain.shared_runtime_libraries
        or tuple(
            (image.path, image.file.device, image.file.inode, image.file.size)
            for image in shared
        )
        != toolchain.shared_runtime_library_files
    ):
        raise BuildError(
            _SUBJECT_CHANGED,
            "Probe child shared runtime library differs from the toolchain",
        )


def _archived_startup_module(
    archive: SealedStartupArchive, name: str, origin: object, loader: str
) -> tuple[str, str]:
    """Classify, never stat, a startup module that must come from the archive."""

    inside = archive.path + "/"
    member = (
        origin.removeprefix(inside)
        if isinstance(origin, str) and origin.startswith(inside)
        else None
    )
    if loader != _STARTUP_ARCHIVE_LOADER or member not in dict(archive.members):
        raise BuildError(
            _SUBJECT_UNKNOWN,
            f"Startup module {name} is not from the sealed startup archive",
        )
    return name, member


def _runtime_facts(
    facts: Mapping[str, str], archive: SealedStartupArchive | None
) -> tuple[tuple[str, str], ...]:
    values = dict(facts)
    if archive is not None:
        inside = repr(archive.path)
        values["path"] = values.get("path", "").replace(
            inside, repr(_STARTUP_ARCHIVE_PLACEHOLDER)
        )
    return tuple(sorted(values.items()))


def _observe_mediated_child(
    toolchain: PythonToolchain,
    flags: Sequence[str],
    environment: Mapping[str, str],
    code: str,
    payload: bytes,
    *,
    authority: object,
    deadline: object,
    deadline_seconds: float,
    startup_archive: SealedStartupArchive | None,
    direct_runtime: bool,
    result_prefix: bytes,
    result_limit: int,
    projection: object | None = None,
) -> ObservedPythonExecution:
    """The mediated counterpart of ``_observe_child`` for ONE exchange (S4d-2b).

    The same child is launched through the sealed loader under the authority's
    bound namespace and driven through logical frames under the caller's ONE
    deadline (``deadline_seconds`` can only tighten it). At ready, before the
    payload, and again at result: ``/proc/<pid>/exe`` must be the sealed loader,
    every executable mapping a sealed namespace image (several ranges of one
    image are one key) within the supervisor's executable history, the runtime
    image keyed by ``toolchain.runtime_executable`` with ``runtime_digest`` and
    the ``libpython`` images equal to ``shared_runtime_libraries``, and the
    mappings unchanged. Startup modules must come from the sealed archive at
    its virtual key through ``zipimporter``. Interpreter configuration comes
    from bound namespace facts. The subject is built before release; the
    witness is issued for its observation identity only for a clean finish
    whose image history is still the one projected. Anything else is
    ``builder.python_execution_subject_unknown`` or ``..._changed``. The
    subject closes the S1 residuals of ``MEDIATED_SUBJECT_CLOSURES`` (the
    namespace holds no bytecode-cache key and the child maps no data file);
    ``kernel-provided-inputs`` stays open, so the result stays Unknown.
    """

    from literate_ai.adapters import native_mediation as mediation
    from literate_ai.contracts import native_mediation as mediation_policy

    selected = _execution_subject_flags(flags)
    if not isinstance(environment, Mapping) or any(
        not isinstance(key, str) or not isinstance(value, str)
        for key, value in environment.items()
    ):
        raise ValueError("Python execution subject environment must map strings")
    if type(authority) is not mediation.MediationAuthority:
        raise TypeError("mediation must be a MediationAuthority")
    if type(deadline) is not mediation.MediationDeadline:
        raise TypeError("mediation deadline must be a MediationDeadline")
    if not direct_runtime:
        raise BuildError(_SUBJECT_UNKNOWN, "Mediation runs the runtime directly")
    if startup_archive is None or type(startup_archive) is not SealedStartupArchive:
        raise BuildError(_SUBJECT_UNKNOWN, "Mediation needs the sealed archive")
    configured = dict(environment)
    if _STARTUP_ARCHIVE_VARIABLE in configured:
        raise ValueError(
            "Python execution subject environment cannot set PYTHONPATH "
            "beside a startup archive"
        )
    if _pycache_prefix(selected) is not None:
        raise BuildError(_SUBJECT_UNKNOWN, "Mediation binds no bytecode cache prefix")
    if deadline_seconds <= 0:
        raise BuildError(_SUBJECT_UNKNOWN, "Observation deadline already expired")
    deadline.tighten(deadline.now() + deadline_seconds)
    key = mediation_policy.STARTUP_ARCHIVE_KEY
    try:
        namespace = authority.namespace
        held = namespace.entries.get(key)
        if (
            held is None
            or held.kind != "held-archive"
            or (held.digest, held.size, held.members)
            != (startup_archive.digest, startup_archive.size, startup_archive.members)
        ):
            raise BuildError(_SUBJECT_UNKNOWN, "Namespace holds another archive")
        _require_startup_archive(startup_archive)
    except mediation.MediationUnknown as exc:
        raise BuildError(_SUBJECT_UNKNOWN, f"Mediation refused: {exc.reason}") from exc
    if projection is not None and (
        type(projection) is not mediation.MediatedInputProjection
    ):
        raise TypeError("mediation projection must be a MediatedInputProjection")
    arguments, child_environment = mediated_launch_inputs(selected, configured, code)
    configured[_STARTUP_ARCHIVE_VARIABLE] = _STARTUP_ARCHIVE_PLACEHOLDER

    def agree(phase: str, *, policy_identity, namespace_identity, launch, kernel):
        """Every bound identity of this child equals the projection (S4d-3a)."""

        if projection is None:
            return
        observed = (policy_identity, namespace_identity, launch, kernel)
        expected = (
            projection.policy,
            projection.namespace,
            projection.launch,
            projection.kernel_inputs,
        )
        for name, value, wanted in zip(
            ("policy", "namespace", "launch", "kernel_inputs"),
            observed,
            expected,
            strict=True,
        ):
            if value != wanted:
                raise BuildError(
                    _SUBJECT_UNKNOWN,
                    f"Mediated projection disagrees at {phase}: {name}",
                )

    child = mediation.MediatedChild.launch(
        namespace,
        executable=toolchain.runtime_executable,
        arguments=arguments,
        environment=child_environment,
        deadline=deadline,
        stage_python=toolchain.runtime_executable,
        stdin=None,
        exchange=True,
        authority=authority,
    )
    if isinstance(child, mediation.MediatedRun):
        raise BuildError(
            _SUBJECT_UNKNOWN,
            "Mediated child did not start: " + ",".join(child.refusals),
        )
    try:
        ready = child.read_line(_SUBJECT_REPORT_LIMIT_BYTES)
        report = _parse_subject_report(ready)
        if report["executable"] != toolchain.runtime_executable:
            raise BuildError(_SUBJECT_UNKNOWN, "Mediated child reports another runtime")
        child.require_running_loader()
        child.verify_loader_guards()
        agree(
            "ready",
            policy_identity=mediation.mediation_policy_identity(),
            namespace_identity=namespace.identity,
            launch=child.launch_identity,
            kernel=child.kernel_inputs_identity,
        )
        executable, data = child.current_mappings()
        history = set(child.executable_images)
        if child.loader_key not in executable or not set(executable) <= history:
            raise BuildError(_SUBJECT_UNKNOWN, "Mediated mappings outside the history")
        images = tuple(
            (name, namespace.entries[name].digest, namespace.entries[name].size)
            for name in executable
        )
        _require_mediated_runtime(toolchain, images)
        archived = []
        import_system = []
        for name, origin, loader, _cached in report["modules"]:
            if loader in _IMPORT_SYSTEM_LOADERS:
                import_system.append((name, loader))
                continue
            if name == "__main__" and origin is None:
                continue
            member = (
                origin.removeprefix(key + "/")
                if isinstance(origin, str) and origin.startswith(key + "/")
                else None
            )
            if loader != _STARTUP_ARCHIVE_LOADER or member not in dict(
                startup_archive.members
            ):
                raise BuildError(
                    _SUBJECT_UNKNOWN,
                    f"Startup module {name} is not from the sealed startup archive",
                )
            archived.append((name, member))
        configuration = _mediated_configuration(namespace, report["executable"])
        bytecode_cache = _mediated_bytecode_exclusion(namespace, startup_archive)
        child.write_frame("payload", payload)
        result = child.read_line(result_limit)
        if not result.startswith(result_prefix):
            raise BuildError(
                _SUBJECT_UNKNOWN, "Observed child result is not recognized"
            )
        child.require_running_loader()
        child.verify_loader_guards()
        agree(
            "result",
            policy_identity=mediation.mediation_policy_identity(),
            namespace_identity=namespace.identity,
            launch=child.launch_identity,
            kernel=child.kernel_inputs_identity,
        )
        if child.current_mappings() != (executable, data):
            raise BuildError(_SUBJECT_CHANGED, "Observed child mappings changed")
        history = tuple(sorted(child.executable_images))
        if data:
            raise BuildError(_SUBJECT_UNKNOWN, "Mediated child maps data files")
        subject = PythonExecutionSubject(
            toolchain_identity=toolchain.identity,
            flags=selected,
            environment_identity=_subject_identity(
                (("environment", tuple(sorted(configured.items()))),)
            ),
            native_images=(),
            data_mappings=(),
            startup_modules=(),
            import_system_modules=tuple(import_system),
            interpreter_configuration=configuration,
            runtime_facts=_mediated_runtime_facts(report["facts"]),
            bytecode_cache=bytecode_cache,
            startup_archive=PythonStartupArchive(
                digest=startup_archive.digest,
                size=startup_archive.size,
                members=startup_archive.members,
                modules=tuple(archived),
            ),
            mediation=PythonMediation(
                policy=mediation.mediation_policy_identity(),
                namespace=namespace.identity,
                launch=child.launch_identity,
                kernel_inputs=child.kernel_inputs_identity or "",
                loader=child.loader_key,
                images=images,
                history=history,
                data=data,
                projection=None if projection is None else projection.identity,
            ),
        )
        child.write_frame("release", b"\n")
        child.close_stdin()
        run, witness = child.finish(projection=subject.observation_identity)
    except mediation.MediationUnknown as exc:
        raise BuildError(
            _SUBJECT_UNKNOWN,
            f"Mediation refused: {exc.reason}; " + ",".join(child.refusals),
        ) from exc
    finally:
        child.close()
    if run.refusals or witness is None:
        raise BuildError(
            _SUBJECT_UNKNOWN, "Mediated child refused: " + ",".join(run.refusals)
        )
    if tuple(sorted(run.executable_images)) != history:
        raise BuildError(_SUBJECT_UNKNOWN, "Mediated image history changed at exit")
    agree(
        "exit",
        policy_identity=run.policy_identity,
        namespace_identity=run.namespace_identity,
        launch=run.launch_identity,
        kernel=run.kernel_inputs_identity,
    )
    return ObservedPythonExecution(
        subject,
        result.removeprefix(result_prefix),
        (ready, result),
        mediation_witness=witness,
    )


def mediated_launch_inputs(
    flags: Sequence[str], environment: Mapping[str, str], code: str
) -> tuple[list[str], dict[str, str]]:
    """(arguments, child environment) of a mediated child: the ONE construction.

    ``code`` is the complete child program (subject report included). The
    archive is named by its virtual key. A zero-child projection uses exactly
    this, so it cannot drift from the launched child.
    """

    from literate_ai.contracts import native_mediation as mediation_policy

    selected = _execution_subject_flags(flags)
    if _STARTUP_ARCHIVE_VARIABLE in environment:
        raise ValueError(
            "Python execution subject environment cannot set PYTHONPATH "
            "beside a startup archive"
        )
    child_environment = dict(environment)
    child_environment[_STARTUP_ARCHIVE_VARIABLE] = mediation_policy.STARTUP_ARCHIVE_KEY
    return [*selected, "-c", code], child_environment


def _require_mediated_runtime(
    toolchain: PythonToolchain, images: Sequence[tuple[str, str, int]]
) -> None:
    by_key = {name: digest for name, digest, _size in images}
    if by_key.get(toolchain.runtime_executable) != toolchain.runtime_digest:
        raise BuildError(
            _SUBJECT_CHANGED, "Probe child runtime differs from the toolchain"
        )
    shared = tuple(
        (name, digest)
        for name, digest, _size in images
        if Path(name).name.startswith("libpython")
    )
    if shared != toolchain.shared_runtime_libraries:
        raise BuildError(
            _SUBJECT_CHANGED,
            "Probe child shared runtime library differs from the toolchain",
        )


def _mediated_configuration(
    namespace, executable: str
) -> tuple[PythonInterpreterConfiguration, ...]:
    """``pyvenv.cfg`` candidates from bound namespace facts only."""

    if not executable or not os.path.isabs(executable):
        raise BuildError(_SUBJECT_UNKNOWN, "Probe child executable is not absolute")
    invocation = Path(executable)
    recorded = []
    for candidate in (invocation.parent, invocation.parent.parent):
        path = str(candidate / "pyvenv.cfg")
        entry = namespace.entries.get(path)
        if entry is None or entry.kind != "absent":
            # A present configuration is not part of the reviewed shape.
            raise BuildError(
                _SUBJECT_UNKNOWN, f"Interpreter configuration is unbound: {path}"
            )
        recorded.append(PythonInterpreterConfiguration(path, None))
    return tuple(recorded)


_BYTECODE_SUFFIXES = (".pyc", ".pyo")


def _mediated_bytecode_exclusion(namespace, startup_archive) -> str:
    """``namespace-excluded`` only when no bytecode cache is reachable at all.

    Under mediation the child opens only namespace keys (an unlisted path is
    refused, which refuses the witness) and never writes (a write open is
    refused); a link is followed only to another key. So when no READABLE key
    (a sealed file, image or archive) is a ``__pycache__`` path or a bytecode
    file and the sealed archive holds only ``.py`` members, no bytecode cache
    can be read or written by this child. A bound absence (getpath's ``os.pyc``
    landmark probe) holds no bytes. Anything else is Unknown.
    """

    for key, entry in namespace.entries.items():
        parts = key.split("/")
        if not entry.is_file:
            continue
        if "__pycache__" in parts or key.endswith(_BYTECODE_SUFFIXES):
            raise BuildError(
                _SUBJECT_UNKNOWN, f"Mediated namespace binds a bytecode cache: {key}"
            )
    for member, _digest in startup_archive.members:
        if not member.endswith(".py") or "__pycache__" in member.split("/"):
            raise BuildError(
                _SUBJECT_UNKNOWN, f"Startup archive holds bytecode: {member}"
            )
    return "namespace-excluded"


def _mediated_runtime_facts(facts: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    from literate_ai.contracts import native_mediation as mediation_policy

    values = dict(facts)
    inside = repr(mediation_policy.STARTUP_ARCHIVE_KEY)
    values["path"] = values.get("path", "").replace(
        inside, repr(_STARTUP_ARCHIVE_PLACEHOLDER)
    )
    return tuple(sorted(values.items()))


def require_unsandboxed_host_build_authorization(
    request: BuildRequest,
    authorization: BuildAuthorization,
) -> None:
    """Reject any grant that describes these ambient-host builders as constrained."""

    if request.sandbox_profile != UNSANDBOXED_HOST_BUILD_PROFILE:
        raise BuildError(
            "builder.unsandboxed_host_profile_required",
            "Host builders require the explicit unsandboxed-host build profile",
        )
    if tuple(sorted(request.requested_privileges)) != (
        UNSANDBOXED_HOST_BUILD_PRIVILEGES
    ):
        raise BuildError(
            "builder.ambient_privileges_required",
            "Host builders require the complete ambient host privilege set",
        )
    if authorization.profile is not SecurityProfile.YOLO or not authorization.warning:
        raise BuildError(
            "builder.yolo_authorization_required",
            "Unsandboxed host builds require an explicitly acknowledged YOLO grant",
        )
    if authorization.privileges != UNSANDBOXED_HOST_BUILD_PRIVILEGES:
        raise BuildError(
            "builder.authorization_privilege_mismatch",
            "Build authorization does not carry every ambient host privilege",
        )


def canonical_tree_digest(root: Path) -> str:
    root = root.resolve(strict=True)
    entries: list[dict[str, object]] = []
    for path in root.rglob("*"):
        if path.is_symlink():
            raise BuildError(
                "builder.source_symlink", f"Source symlink rejected: {path}"
            )
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            content = path.read_bytes()
            entries.append(
                {
                    "path": relative,
                    "size": len(content),
                    "digest": f"sha256:{hashlib.sha256(content).hexdigest()}",
                }
            )
    entries.sort(key=lambda entry: str(entry["path"]))
    payload = json.dumps(
        entries,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def _require_source_tree_unchanged(root: Path, expected_digest: str) -> None:
    if canonical_tree_digest(root) != expected_digest:
        raise BuildError(
            "builder.source_changed_during_build",
            "Source tree changed during compilation",
        )


@dataclass(frozen=True, slots=True)
class BuildArtifact:
    artifact_digest: str
    artifact_path: Path
    source_bundle_digest: str
    authorization_id: str
    compiled_files: tuple[str, ...]
    toolchain_identity: str


class GuardedPythonBuilder:
    """Compile only after exact authorization and source-tree checks pass."""

    builder_id = "builder:python-bytecode@1"

    def __init__(
        self,
        authorization_verifier: BuildAuthorizationVerifier | None = None,
        *,
        toolchain: PythonToolchain | None = None,
        timeout_seconds: float = DEFAULT_PYTHON_BUILD_TIMEOUT_SECONDS,
        stdout_limit_bytes: int = DEFAULT_PYTHON_STDOUT_LIMIT_BYTES,
        stderr_limit_bytes: int = DEFAULT_PYTHON_STDERR_LIMIT_BYTES,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("Python build timeout must be positive")
        if stdout_limit_bytes <= 0 or stderr_limit_bytes <= 0:
            raise ValueError("Python compiler output limits must be positive")
        self.authorization_verifier = (
            authorization_verifier or FailClosedBuildAuthorizationVerifier()
        )
        self.toolchain = toolchain or discover_python_toolchain()
        self.timeout_seconds = timeout_seconds
        self.stdout_limit_bytes = stdout_limit_bytes
        self.stderr_limit_bytes = stderr_limit_bytes

    def build(
        self,
        request: BuildRequest,
        authorization: BuildAuthorization,
        *,
        source_root: Path,
        artifact_store: Path,
        now: datetime,
    ) -> BuildArtifact:
        self.authorization_verifier.require_build_valid(authorization, request, now=now)
        require_unsandboxed_host_build_authorization(request, authorization)
        if request.builder_id != self.builder_id:
            raise BuildError(
                "builder.identity_mismatch", "Build request selected another builder"
            )
        if "python-bytecode" not in request.allowed_outputs:
            raise BuildError(
                "builder.output_not_authorized",
                "Python bytecode output is not authorized",
            )
        if request.toolchain_digest != self.toolchain.identity:
            # A request authorized against a v1 toolchain identity lands here
            # too: v1 never equals v2, so it must be re-authorized.
            if python_toolchain_identity_is_retired_v1(
                self.toolchain, request.toolchain_digest
            ):
                raise BuildError(
                    "builder.toolchain_identity_requalify",
                    "Build request carries the retired "
                    f"{PYTHON_TOOLCHAIN_IDENTITY_V1} identity of this Python "
                    f"toolchain; re-authorize under {PYTHON_TOOLCHAIN_IDENTITY_SCHEMA}",
                )
            raise BuildError(
                "builder.toolchain_mismatch",
                "Build request selected another Python toolchain or a toolchain "
                "identity schema other than "
                f"{PYTHON_TOOLCHAIN_IDENTITY_SCHEMA}; re-authorize the build",
            )
        environment = controlled_python_environment(dict(os.environ))
        self.toolchain.require_unchanged(environment)
        actual_source_digest = canonical_tree_digest(source_root)
        if actual_source_digest != request.source_bundle_digest:
            raise BuildError(
                "builder.source_digest_mismatch",
                "Source tree changed after authorization",
            )
        destination_root = artifact_store.resolve()
        destination_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix="python-build-", dir=destination_root))
        compiled: list[str] = []
        try:
            resolved_source = source_root.resolve(strict=True)
            batch, batch_bytes = [], 2

            def compile_batch():
                nonlocal batch_bytes
                if not batch:
                    return
                content = json.dumps(
                    [relative for relative, _target in batch],
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8")
                if len(content) != batch_bytes:
                    raise BuildError(
                        "builder.python_compile_input_invalid",
                        "Python compiler batch differs from its bounded selection",
                    )
                # One bounded compiler invocation consumes the whole batch.
                # Keep the same full launcher/runtime checks around every real
                # subprocess, and the existing full source checks around build.
                self.toolchain.require_unchanged(environment)
                try:
                    completed = _run_bounded_process(
                        [
                            *self.toolchain.command,
                            "-I",
                            "-S",
                            "-c",
                            _PYTHON_COMPILE_SCRIPT,
                            str(resolved_source),
                            str(staging),
                        ],
                        cwd=resolved_source,
                        environment=environment,
                        timeout_seconds=self.timeout_seconds,
                        stdout_limit_bytes=self.stdout_limit_bytes,
                        stderr_limit_bytes=self.stderr_limit_bytes,
                        error_prefix="builder.python_compile",
                        input_bytes=content,
                        input_limit_bytes=_PYTHON_COMPILE_BATCH_BYTES,
                    )
                finally:
                    self.toolchain.require_unchanged(environment)
                if completed.returncode != 0 or any(
                    not target.is_file() for _relative, target in batch
                ):
                    detail = (completed.stdout + completed.stderr)[-4000:].decode(
                        "utf-8", errors="replace"
                    )
                    raise BuildError(
                        "builder.python_compile_failed",
                        "Python bytecode compilation failed: " + detail,
                    )
                compiled.extend(
                    target.relative_to(staging).as_posix()
                    for _relative, target in batch
                )
                batch.clear()
                batch_bytes = 2

            for source in sorted(resolved_source.rglob("*.py")):
                if source.is_symlink():
                    raise BuildError(
                        "builder.source_symlink",
                        f"Source symlink rejected: {source}",
                    )
                relative = source.relative_to(resolved_source)
                target = staging / relative.with_suffix(".pyc")
                relative_text = relative.as_posix()
                encoded_bytes = len(
                    json.dumps(relative_text, ensure_ascii=False).encode("utf-8")
                )
                if encoded_bytes + 2 > _PYTHON_COMPILE_BATCH_BYTES:
                    raise BuildError(
                        "builder.python_compile_input_exceeded",
                        "Python source path exceeds the compiler input bound",
                    )
                if batch and (
                    len(batch) == _PYTHON_COMPILE_BATCH_FILES
                    or batch_bytes + encoded_bytes + 1 > _PYTHON_COMPILE_BATCH_BYTES
                ):
                    compile_batch()
                target.parent.mkdir(parents=True, exist_ok=True)
                batch_bytes += encoded_bytes + bool(batch)
                batch.append((relative_text, target))
            compile_batch()
            _require_source_tree_unchanged(source_root, actual_source_digest)
            manifest = {
                "builder_id": self.builder_id,
                "source_bundle_digest": actual_source_digest,
                "authorization_id": authorization.authorization_id,
                "toolchain_identity": self.toolchain.identity,
                "compiled_files": compiled,
                "files": [
                    {
                        "path": path.relative_to(staging).as_posix(),
                        "digest": (
                            f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"
                        ),
                    }
                    for path in sorted(staging.rglob("*.pyc"))
                ],
            }
            manifest_bytes = json.dumps(
                manifest, sort_keys=True, separators=(",", ":")
            ).encode()
            artifact_digest = f"sha256:{hashlib.sha256(manifest_bytes).hexdigest()}"
            (staging / "build-manifest.json").write_bytes(manifest_bytes)
            if not _cached_artifact_matches(staging, manifest, manifest_bytes):
                raise BuildError(
                    "builder.artifact_invalid",
                    "Built artifact differs from its exact manifest",
                )
            final = destination_root / artifact_digest.removeprefix("sha256:")
            if final.exists():
                if not _cached_artifact_matches(final, manifest, manifest_bytes):
                    raise BuildError(
                        "builder.artifact_collision", "Existing artifact differs"
                    )
                shutil.rmtree(staging)
            else:
                os.replace(staging, final)
            return BuildArtifact(
                artifact_digest=artifact_digest,
                artifact_path=final,
                source_bundle_digest=actual_source_digest,
                authorization_id=authorization.authorization_id,
                compiled_files=tuple(compiled),
                toolchain_identity=self.toolchain.identity,
            )
        except Exception:
            if staging.exists():
                shutil.rmtree(staging)
            raise


def _cached_artifact_matches(
    root: Path,
    manifest: dict[str, object],
    manifest_bytes: bytes,
) -> bool:
    if root.is_symlink() or not root.is_dir():
        return False
    existing_manifest = root / "build-manifest.json"
    if (
        existing_manifest.is_symlink()
        or not existing_manifest.is_file()
        or existing_manifest.read_bytes() != manifest_bytes
    ):
        return False
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list):
        return False
    expected = {
        str(item["path"]): str(item["digest"])
        for item in raw_files
        if isinstance(item, dict) and set(item) == {"path", "digest"}
    }
    if len(expected) != len(raw_files):
        return False
    actual: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            return False
        if path.is_dir():
            continue
        if not path.is_file():
            return False
        relative = path.relative_to(root).as_posix()
        if relative == "build-manifest.json":
            continue
        actual[relative] = f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"
    return actual == expected


__all__ = [
    "BuildArtifact",
    "BuildError",
    "GuardedPythonBuilder",
    "PYTHON_TOOLCHAIN_IDENTITY_SCHEMA",
    "PYTHON_TOOLCHAIN_IDENTITY_SCHEMAS",
    "PYTHON_TOOLCHAIN_IDENTITY_V1",
    "PYTHON_TOOLCHAIN_IDENTITY_V2",
    "PythonToolchain",
    "SHARED_RUNTIME_LIBRARIES_OBSERVED",
    "SHARED_RUNTIME_LIBRARIES_UNOBSERVED",
    "UNSANDBOXED_HOST_BUILD_PRIVILEGES",
    "UNSANDBOXED_HOST_BUILD_PROFILE",
    "canonical_tree_digest",
    "discover_python_toolchain",
    "executable_file_digest",
    "python_toolchain_identity_is_retired_v1",
    "require_unsandboxed_host_build_authorization",
]

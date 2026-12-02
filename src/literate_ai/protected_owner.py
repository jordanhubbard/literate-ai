"""Protected update-owner entry (ADR 0082 §10).

The REQUIRED source-intelligence owner accepts provider bytes only inside an
update owner process that is non-dumpable for its whole lifetime, from
BEFORE any custody handle exists (core-15 stage and area descriptors, the
held output, the data-directory parents, the broker's pipes and the provider
itself). A same-uid peer cannot then reach any of them through
``/proc/<owner>/{fd,mem}``, ``process_vm_*``, ``pidfd_getfd`` or ptrace.

Entry, at the process boundary only (never for an in-process ``main(argv)``
call): ``reexec_protected`` re-executes the CURRENT interpreter invocation
(``sys.orig_argv``) with ``execveat`` of a sealed, execute-only (0100) memfd
copy of the interpreter's ``PT_INTERP`` loader. ``would_dump`` gives the
fresh mm the non-dumpable ``fs.suid_dumpable`` state. Every descriptor other
than stdio is made close-on-exec first, so no pre-existing object handle is
carried into custody. The ORIGINAL immutable inputs (the original argv,
working-directory node, ownership, the reviewed plan identity named by
``--expect-plan`` and the interpreter's identity) travel in a second sealed
memfd, written exactly and read back; the new process re-reads the ACTUAL
sealed bytes, verifies every field against itself and the exact descriptor
table, and only then records the witness (``consume_entry``).

Dumpability is never restored and nothing here is claimed to revoke a handle
retroactively. Where the entry is unavailable the update proceeds
unprotected and the source-intelligence owner refuses typed
(``project.source_intelligence_confinement_unavailable``) before any custody.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import struct
import sys
import threading
import weakref
from dataclasses import dataclass

ENVIRONMENT = "LITAI_PROTECTED_OWNER"
SCHEMA = "literate-ai/c2-protected-owner@1"
UNAVAILABLE = "project.source_intelligence_confinement_unavailable"
SUPPORTED_ARCHITECTURES = ("aarch64",)  # QUALIFIED (native entry executed + reviewed)
# IMPLEMENTED but UNQUALIFIED: the x86_64 PT_INTERP re-exec (syscall numbers
# from libseccomp 2.5.5, EM_X86_64 loader check) is compiled/unit-tested
# only; it never executes until a native x86_64 qualification is reviewed.
IMPLEMENTED_ARCHITECTURES = ("aarch64", "x86_64")
_MAXIMUM_INPUTS = 1 << 20


@dataclass(frozen=True, eq=False)
class ProtectedOwner:
    """Issued ONLY by ``consume_entry`` after the fresh-mm checks. The
    original inputs are an IMMUTABLE byte snapshot (``snapshot``; ``inputs``
    returns a fresh decoded copy). The snapshot digest and the lifetime facts
    (pid, entry thread, process start time and the executed loader node) are
    recorded privately at issue and re-proved at EVERY custody use."""

    snapshot: bytes
    digest: str
    pid: int
    thread: int
    start_time: str
    loader_node: tuple

    @property
    def inputs(self) -> dict:
        return json.loads(self.snapshot)


_WITNESS: ProtectedOwner | None = None
_ENTRY_FAILURE: str | None = None
_ENTRY_SEEN = False  # a marker was present: never re-exec again (no loop)
# Registry by object identity: a copied, constructed or foreign witness is
# never one of these (Codex counter codex-c2-protected-owner-entry-lifetime).
_ISSUED: weakref.WeakKeyDictionary[ProtectedOwner, tuple] = weakref.WeakKeyDictionary()
_FIRST_PLAN: dict[int, str] = {}


# Self-contained primitives (stdlib only, so the entry works for any
# supported interpreter before the package's dependencies are imported).
_NR = {
    "aarch64": {"close_range": 436, "execveat": 281},
    "x86_64": {"close_range": 436, "execveat": 322},
}
_ELF_MACHINE = {"aarch64": 183, "x86_64": 62}
_AT_EMPTY_PATH = 0x1000
_F_GET_SEALS = 1034
_F_ADD_SEALS = 1033  # numeric: some CPython builds omit fcntl.F_ADD_SEALS
_INPUT_SEALS = 0xF
_LIBRARY = None


def _libc():
    global _LIBRARY
    import ctypes

    if _LIBRARY is None:
        library = ctypes.CDLL(None, use_errno=True)
        library.syscall.restype = ctypes.c_long
        library.prctl.restype = ctypes.c_int
        library.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _LIBRARY = library
    return _LIBRARY


def _dumpable() -> int:
    return _libc().prctl(3, 0, 0, 0, 0)


def _read_exact(fd: int, size: int) -> bytes:
    chunks, offset = [], 0
    while offset < size:
        chunk = os.pread(fd, min(1 << 20, size - offset), offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


def _seal(label: str, data: bytes, mode: int) -> tuple[int, str]:
    """A new memfd written EXACTLY, sealed WRITE|GROW|SHRINK|SEAL and READ
    BACK (the digest is of the read-back bytes)."""
    import fcntl

    try:
        fd = os.memfd_create(
            "litai-c2:" + label, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING | 0x0010
        )
    except OSError:
        fd = os.memfd_create("litai-c2:" + label, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]
    os.fchmod(fd, mode)
    fcntl.fcntl(fd, _F_ADD_SEALS, _INPUT_SEALS)
    back = _read_exact(fd, os.fstat(fd).st_size)
    if fcntl.fcntl(fd, _F_GET_SEALS) != _INPUT_SEALS or back != data:
        os.close(fd)
        raise OSError("a sealed owner input reads back differently")
    return fd, "sha256:" + hashlib.sha256(back).hexdigest()


def interpreter_of(path: str, machine: str | None = None) -> str | None:
    """ONLY the ``PT_INTERP`` loader path of a little-endian ELF64 (bounded
    header parse). Used for the protected OWNER's own interpreter, whose
    RPATH/RUNPATH is irrelevant to it (the loader resolves the interpreter's
    libraries normally); the stricter PROVIDER dependency policy stays in
    ``source_intelligence_binding._elf`` (unchanged, Codex native entry
    replay)."""
    with open(path, "rb") as stream:
        header = stream.read(64)
        if (
            len(header) < 64
            or header[:4] != b"\x7fELF"
            or header[4] != 2
            or header[5] != 1
        ):
            return None
        (e_machine,) = struct.unpack_from("<H", header, 18)
        if machine is not None and e_machine != _ELF_MACHINE.get(machine):
            return None  # an interpreter of a foreign ELF machine never re-execs
        (program_offset,) = struct.unpack_from("<Q", header, 32)
        entry_size, count = struct.unpack_from("<HH", header, 54)
        if not 0 < count <= 128 or entry_size < 56:
            return None
        stream.seek(program_offset)
        table = stream.read(entry_size * count)
        for index in range(count):
            kind, _flags, offset, _a, _p, size, _m, _al = struct.unpack_from(
                "<IIQQQQQQ", table, index * entry_size
            )
            if kind == 3:
                if not 0 < size <= 4096:
                    return None
                stream.seek(offset)
                return stream.read(size).rstrip(b"\0").decode()
    return None


def _start_time() -> str:
    """Field 22 of /proc/self/stat: unchanged by exec, new for a fork."""
    with open("/proc/self/stat", "rb") as stream:
        text = stream.read().decode()
    return text[text.rindex(")") + 2 :].split()[19]


def _executed_image() -> tuple:
    """(dev, ino, mode) of the mm's executed file (``/proc/self/exe``): set
    only by an exec, never by ``PR_SET_DUMPABLE`` or an environment marker."""
    status = os.stat("/proc/self/exe")
    return (status.st_dev, status.st_ino, stat.S_IMODE(status.st_mode))


def _sha(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _option(arguments, name: str):
    for index, item in enumerate(arguments):
        if item == name and index + 1 < len(arguments):
            return arguments[index + 1]
        if item.startswith(name + "="):
            return item.split("=", 1)[1]
    return None


def _original_inputs(arguments) -> dict:
    cwd = os.getcwd()
    node = os.stat(cwd)
    executable = os.path.realpath(sys.executable)
    return {
        "schema": SCHEMA,
        "orig_argv": list(sys.orig_argv),
        "argv": list(sys.argv),
        "cwd": cwd,
        "cwd_node": [node.st_dev, node.st_ino],
        "uid": os.getuid(),
        "gid": os.getgid(),
        "pid": os.getpid(),
        "executable": sys.executable,
        "executable_digest": _sha(executable),
        "expected_plan": _option(arguments, "--expect-plan"),
    }


def wants_protection(arguments) -> bool:
    """``litai update ... --apply``: the only command whose plan can bind the
    REQUIRED source-intelligence owner step."""
    positional = [item for item in arguments if not item.startswith("-")]
    return bool(positional) and positional[0] == "update" and "--apply" in arguments


def reexec_protected(arguments, *, qualification_grant: object = None) -> None:
    """Re-execute this invocation as the protected owner. Returns only when
    the entry is unavailable here (the owner step then refuses typed).

    ``qualification_grant`` is TEST-ONLY (``source_intelligence_arch.
    QualificationGrant``): a native-qualification harness may enter an
    implemented but unqualified architecture. The CLI process entry
    (``enter_from_process_entry``) never passes one."""
    global _ENTRY_FAILURE
    if ENVIRONMENT in os.environ or _WITNESS is not None or _ENTRY_SEEN:
        return
    granted = False
    if qualification_grant is not None:
        from literate_ai.source_intelligence_arch import admits, profile_for

        granted = platform.machine() in IMPLEMENTED_ARCHITECTURES and admits(
            profile_for(), qualification_grant
        )
    if (
        sys.platform.startswith("linux")
        and platform.machine() in IMPLEMENTED_ARCHITECTURES
        and (platform.machine() not in SUPPORTED_ARCHITECTURES)
        and not granted
    ):
        _ENTRY_FAILURE = (
            f"{UNAVAILABLE}: the {platform.machine()} protected owner entry "
            "is implemented "
            "but unqualified (never executed natively; an open release blocker)"
        )
        return
    if not sys.platform.startswith("linux") or not (
        platform.machine() in SUPPORTED_ARCHITECTURES or granted
    ):
        _ENTRY_FAILURE = (
            f"no protected owner entry on {sys.platform}/{platform.machine()}"
        )
        return
    try:
        import ctypes

        numbers = _NR[platform.machine()]
        executable = os.path.realpath(sys.executable)
        interpreter = interpreter_of(executable, platform.machine())
        if not interpreter or not interpreter.startswith("/"):
            _ENTRY_FAILURE = (
                f"{UNAVAILABLE}: the interpreter {executable} "
                "has no absolute PT_INTERP loader"
            )
            return
        with open(os.path.realpath(interpreter), "rb") as stream:
            loader_bytes = stream.read()
        loader_fd, loader_digest = _seal("owner-loader", loader_bytes, 0o100)
        original = _original_inputs(arguments)
        loader_status = os.fstat(loader_fd)
        # The FRESH-MM witness: after the exec, /proc/self/exe must be THIS
        # sealed, execute-only loader memfd (only an exec sets it).
        original["loader_node"] = [loader_status.st_dev, loader_status.st_ino, 0o100]
        original["loader_digest"] = loader_digest
        original["start_time"] = _start_time()
        blob = json.dumps(original, sort_keys=True, separators=(",", ":")).encode()
        inputs_fd, inputs_digest = _seal("owner-inputs", blob, 0o400)
        library = _libc()
        sys.stdout.flush()
        sys.stderr.flush()
        # Every descriptor above stdio becomes close-on-exec; only the sealed
        # inputs survive the exec (the loader is executed, never inherited).
        if (
            library.syscall(
                numbers["close_range"],
                ctypes.c_uint(3),
                ctypes.c_uint(0xFFFFFFFF),
                ctypes.c_uint(4),
            )
            != 0
        ):
            _ENTRY_FAILURE = "close_range(CLOEXEC) is unavailable"
            return
        os.set_inheritable(inputs_fd, True)
        environment = dict(os.environ)
        environment[ENVIRONMENT] = f"{inputs_fd}:{inputs_digest}"
        argv = [interpreter.encode(), sys.executable.encode()] + [
            item.encode() for item in sys.orig_argv[1:]
        ]
        envp = [f"{key}={value}".encode() for key, value in environment.items()]
        c_argv = (ctypes.c_char_p * (len(argv) + 1))(*argv, None)
        c_envp = (ctypes.c_char_p * (len(envp) + 1))(*envp, None)
        library.syscall(
            numbers["execveat"],
            loader_fd,
            ctypes.c_char_p(b""),
            c_argv,
            c_envp,
            _AT_EMPTY_PATH,
        )
        _ENTRY_FAILURE = (
            f"{UNAVAILABLE}: the protected re-exec failed (errno {ctypes.get_errno()})"
        )
    except Exception as exc:  # noqa: BLE001 - the owner step refuses typed later
        cause = getattr(exc, "code", None) or type(exc).__name__
        _ENTRY_FAILURE = (
            f"{UNAVAILABLE}: the protected re-exec is unavailable ({cause}: {exc})"
        )


def consume_entry() -> None:
    """In the re-executed process, before anything else: verify the sealed
    original inputs and the exact descriptor table, then record the witness."""
    global _WITNESS, _ENTRY_FAILURE, _ENTRY_SEEN
    marker = os.environ.pop(ENVIRONMENT, None)
    if marker is None:
        return
    _ENTRY_SEEN = True
    try:
        import fcntl

        text_fd, digest = marker.split(":", 1)
        fd = int(text_fd)
        try:
            descriptors = sorted(int(name) for name in os.listdir("/proc/self/fd"))
            listing = [item for item in descriptors if item not in (0, 1, 2, fd)]
            if [item for item in descriptors if item in (0, 1, 2, fd)] != sorted(
                {0, 1, 2, fd}
            ) or len(listing) != 1:
                raise ValueError(f"unexpected descriptors at entry: {descriptors}")
            size = os.fstat(fd).st_size
            if (
                fcntl.fcntl(fd, _F_GET_SEALS) != _INPUT_SEALS
                or not 0 < size <= _MAXIMUM_INPUTS
            ):
                raise ValueError("the sealed inputs are not the owner's sealed memfd")
            blob = _read_exact(fd, size)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if "sha256:" + hashlib.sha256(blob).hexdigest() != digest:
            raise ValueError("the sealed inputs read back differently")
        inputs = json.loads(blob)
        node = os.stat(inputs["cwd"])
        if (
            inputs.get("schema") != SCHEMA
            or inputs["orig_argv"][1:] != list(sys.orig_argv[1:])
            or inputs["pid"] != os.getpid()
            or inputs["uid"] != os.getuid()
            or inputs["gid"] != os.getgid()
            or os.getcwd() != inputs["cwd"]
            or [node.st_dev, node.st_ino] != inputs["cwd_node"]
            or _sha(os.path.realpath(inputs["executable"]))
            != inputs["executable_digest"]
        ):
            raise ValueError("the original immutable inputs differ after the re-exec")
        if _dumpable() == 1:
            raise ValueError("the re-executed owner is still dumpable")
        image = _executed_image()
        if list(image) != list(inputs.get("loader_node") or ()) or image[2] != 0o100:
            raise ValueError(
                "this process did not exec the entry's sealed execute-only loader"
            )
        if inputs.get("start_time") != _start_time():
            raise ValueError("the entry inputs belong to another process lifetime")
        facts = (
            digest,
            os.getpid(),
            threading.get_native_id(),
            _start_time(),
            tuple(image),
        )
        witness = ProtectedOwner(bytes(blob), *facts)
        _ISSUED[witness] = facts
        _WITNESS = witness
    except Exception as exc:  # noqa: BLE001 - recorded; the owner step refuses
        _WITNESS = None
        _ENTRY_FAILURE = f"the protected owner entry was not verified: {exc}"


def enter_from_process_entry(arguments) -> None:
    """The CLI process boundary: consume a pending entry, else re-exec an
    ``update --apply`` invocation as the protected owner."""
    consume_entry()
    if _WITNESS is None and wants_protection(arguments):
        reexec_protected(arguments)


def _alive(witness) -> bool:
    """Re-proved at every custody use: issued here (object identity), same
    pid, entry thread, process start time and executed loader node."""
    try:
        return (
            type(witness) is ProtectedOwner
            and witness in _ISSUED
            and _ISSUED[witness]
            == (
                witness.digest,
                witness.pid,
                witness.thread,
                witness.start_time,
                tuple(witness.loader_node),
            )
            and "sha256:" + hashlib.sha256(witness.snapshot).hexdigest()
            == witness.digest
            and witness.pid == os.getpid()
            and witness.thread == threading.get_native_id()
            and witness.start_time == _start_time()
            and _executed_image() == tuple(witness.loader_node)
        )
    except OSError:
        return False


def protected_owner() -> ProtectedOwner | None:
    return _WITNESS if _WITNESS is not None and _alive(_WITNESS) else None


def require_protected_owner(expected_plan: str | None = None) -> ProtectedOwner:
    """The source-intelligence owner's custody precondition: the witness was
    recorded at entry (before any custody), the process is still
    non-dumpable, and the reviewed plan identity is the original one."""
    from literate_ai.project_source_index import ProjectSourceIntelligenceError

    witness = _WITNESS
    if witness is not None and not _alive(witness):
        raise ProjectSourceIntelligenceError(
            UNAVAILABLE,
            "the protected owner witness is not this original process, thre"
            "ad and lifetime",
        )
    if witness is None:
        raise ProjectSourceIntelligenceError(
            UNAVAILABLE,
            "the update owner is not the protected (non-dumpable from entry) owner"
            + (f": {_ENTRY_FAILURE}" if _ENTRY_FAILURE else ""),
        )
    if _dumpable() == 1:
        raise ProjectSourceIntelligenceError(
            UNAVAILABLE, "the protected owner became dumpable"
        )
    original_plan = witness.inputs.get("expected_plan")
    if expected_plan is not None and original_plan is None:
        # An entry WITHOUT ``--expect-plan`` (a non-CLI harness entry) binds
        # the FIRST applied plan identity, once; any later different plan in
        # this owner refuses. The CLI always carries the reviewed identity.
        bound = _FIRST_PLAN.setdefault(id(witness), expected_plan)
        if bound != expected_plan:
            raise ProjectSourceIntelligenceError(
                UNAVAILABLE, "this protected owner already applied another plan"
            )
    elif expected_plan is not None and original_plan != expected_plan:
        raise ProjectSourceIntelligenceError(
            UNAVAILABLE,
            "the protected owner's original plan identity differs from the "
            "applied plan",
        )
    return witness


__all__ = [
    "ProtectedOwner",
    "consume_entry",
    "enter_from_process_entry",
    "protected_owner",
    "reexec_protected",
    "require_protected_owner",
    "wants_protection",
]

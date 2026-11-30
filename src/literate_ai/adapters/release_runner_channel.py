"""The release-runner fail-stop channel and root hook wrapper (D79; inactive).

STANDARD LIBRARY ONLY: the root-owned hook wrapper runs THIS FILE by path
(``python -I .../release_runner_channel.py hook ...``), so a failure to import or
start the admission module can never turn into a plain non-zero hook exit (which
would let ``if: always()`` steps run). The launcher and the admission hook import
the same functions, so there is one wire format.

**Channel custody** (two directories):

* the REQUEST directory is writable by the hook: ``stop-request.json`` (any
  entry of that name stops the runner, so a forged request can only stop its
  own mint) and ``admitted.json``;
* the ACK directory is writable ONLY by the custodian launcher. ``stopped.json``
  is accepted only from there, as a bounded regular file (never through a link or
  reparse point), naming the exact mint, in a directory (and immediate parent)
  no one else can write:
  - POSIX: owner = the launcher uid (parent owner the same or root), no group or
    other write bits;
  - Windows: no reparse point; the owner and every principal granted a
    write-class right are SYSTEM, Administrators or the EXPECTED custodian SID
    from the installed profile (never "whoever owns the path"); a NULL DACL is
    refused.

**Authority**: an acknowledgement is authoritative because of WHERE it is (the
custodian-only ACK directory) and WHAT it names (the exact mint identity the
launcher put in ``LITAI_RUNNER_MINT_ID``). The request nonce it echoes is a
diagnostic only, not an authentication.

Writes are exclusive (``O_CREAT|O_EXCL``, ``O_NOFOLLOW`` where it exists, an
unpredictable temporary name) and renamed inside the directory.

**Wrapper residual, stated**: the wrapper blocks until the custodian has stopped
the mint for a refusal, a malformed record, an API error, a module import or
startup failure and a timeout. A deliberate kill of the trusted wrapper or
launcher themselves (root/admin, or an OS failure) is outside the job-adversary
model; the launcher's admission deadline then bounds it.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import subprocess
import sys
import time

STOP_REQUEST = "stop-request.json"
ADMITTED = "admitted.json"
STOPPED = "stopped.json"
STOP_SCHEMA = "literate-ai/release-runner-stop@2"
MINT_ENVIRONMENT = "LITAI_RUNNER_MINT_ID"
MAX_CHANNEL_BYTES = 8192

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_BINARY = getattr(os, "O_BINARY", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT

# NT write-class rights and the SIDs allowed to hold them on custodian paths.
NT_WRITE_RIGHTS = (
    0x0002  # FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0004  # FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0010  # FILE_WRITE_EA
    | 0x0040  # FILE_DELETE_CHILD
    | 0x0100  # FILE_WRITE_ATTRIBUTES
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x10000000  # GENERIC_ALL
    | 0x40000000  # GENERIC_WRITE
)
NT_TRUSTED_WRITERS = frozenset({"S-1-5-18", "S-1-5-32-544"})
# ACCESS_ALLOWED, ACCESS_ALLOWED_COMPOUND, _OBJECT, _CALLBACK, _CALLBACK_OBJECT
_NT_ALLOW_TYPES = frozenset({0, 4, 5, 9, 11})


class ChannelError(OSError):
    """A channel path failed its custody check."""


def nt_untrusted_writers(owner: str | None, aces, *, custodian_sid=None) -> list[str]:
    """Violations of NT custody: untrusted owners and untrusted writers.

    Trusted principals are SYSTEM, Administrators and the EXPECTED custodian SID
    (``custodian_sid``, from the installed profile; ``None`` means only SYSTEM
    and Administrators). A path's owner is NOT trusted for being the owner: an
    owner outside the trusted set is itself a violation (it holds WRITE_DAC).
    ``aces`` is ``None`` for a NULL DACL (everyone: refused) or a sequence of
    ``(ace_type, mask, sid)``. Pure, so the policy is testable on any host.
    """

    trusted = NT_TRUSTED_WRITERS | ({custodian_sid} if custodian_sid else set())
    violations = set()
    if owner not in trusted:
        violations.add(f"owner {owner}")
    if aces is None:
        violations.add("<NULL DACL>")
        return sorted(violations)
    violations |= {
        sid
        for ace_type, mask, sid in aces
        if ace_type in _NT_ALLOW_TYPES and mask & NT_WRITE_RIGHTS and sid not in trusted
    }
    return sorted(violations)


def _nt_security(path: str):  # pragma: no cover - native Windows only
    """(owner SID, ACEs or None for a NULL DACL) of one path, via advapi32.

    Every call has an explicit Win32 prototype: pointers are pointer-sized
    (``c_void_p``), never ctypes' default ``c_int`` (which truncates on x64).
    """

    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = advapi32.GetNamedSecurityInfoW
    get_info.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,  # SE_OBJECT_TYPE
        wintypes.DWORD,  # SECURITY_INFORMATION
        ctypes.POINTER(ctypes.c_void_p),  # ppsidOwner
        ctypes.POINTER(ctypes.c_void_p),  # ppsidGroup
        ctypes.POINTER(ctypes.c_void_p),  # ppDacl
        ctypes.POINTER(ctypes.c_void_p),  # ppSacl
        ctypes.POINTER(ctypes.c_void_p),  # ppSecurityDescriptor
    ]
    get_info.restype = wintypes.DWORD
    to_string = advapi32.ConvertSidToStringSidW
    to_string.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    to_string.restype = wintypes.BOOL
    get_ace = advapi32.GetAce
    get_ace.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    get_ace.restype = wintypes.BOOL
    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p

    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    status = get_info(
        path,
        1,  # SE_FILE_OBJECT
        0x1 | 0x4,  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        ctypes.byref(owner),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if status != 0:
        raise ChannelError(f"security information unavailable ({status})")

    def sid_string(sid: ctypes.c_void_p) -> str:
        text = wintypes.LPWSTR()
        if not to_string(sid, ctypes.byref(text)):
            raise ChannelError("SID conversion failed")
        try:
            return text.value
        finally:
            local_free(ctypes.cast(text, ctypes.c_void_p))

    try:
        owner_sid = sid_string(owner) if owner.value else None
        if not dacl.value:
            return owner_sid, None
        # ACL header: AclRevision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2).
        count = ctypes.cast(
            ctypes.c_void_p(dacl.value + 4), ctypes.POINTER(ctypes.c_ushort)
        )[0]
        aces = []
        for index in range(count):
            ace = ctypes.c_void_p()
            if not get_ace(dacl, index, ctypes.byref(ace)):
                raise ChannelError("ACE unavailable")
            ace_type = ctypes.cast(ace, ctypes.POINTER(ctypes.c_ubyte))[0]
            mask = ctypes.cast(
                ctypes.c_void_p(ace.value + 4), ctypes.POINTER(ctypes.c_uint32)
            )[0]
            if ace_type in (0, 1):  # ACCESS_ALLOWED / ACCESS_DENIED: SID at +8
                aces.append(
                    (ace_type, mask, sid_string(ctypes.c_void_p(ace.value + 8)))
                )
            else:
                # Object/callback ACEs carry a variable layout; an allow-type
                # one is treated as an untrusted writer (fail closed).
                aces.append((ace_type, mask, "<unparsed ACE>"))
        return owner_sid, aces
    finally:
        local_free(descriptor)


def require_custodian_path(
    path, *, directory: bool, security=None, custodian_sid=None
) -> None:
    """Fail unless ``path`` is custodian-only (POSIX or NT, see the module doc)."""

    path = os.fspath(path)
    try:
        status = os.lstat(path)
    except OSError as exc:
        raise ChannelError(f"{path} is unavailable") from exc
    if (
        stat.S_ISLNK(status.st_mode)
        or getattr(status, "st_file_attributes", 0) & _REPARSE_POINT
    ):
        raise ChannelError(f"{path} is a link or reparse point")
    if directory != stat.S_ISDIR(status.st_mode) or (
        not directory and not stat.S_ISREG(status.st_mode)
    ):
        raise ChannelError(f"{path} has the wrong type")
    if os.name == "nt" or security is not None:
        owner, aces = (security or _nt_security)(path)
        untrusted = nt_untrusted_writers(owner, aces, custodian_sid=custodian_sid)
        if untrusted:
            raise ChannelError(f"{path} is writable by {', '.join(untrusted)}")
        return
    if status.st_mode & 0o022:
        raise ChannelError(f"{path} is group- or other-writable")


def require_ack_directory(
    ack_dir, *, owner_uid: int | None = None, security=None, custodian_sid=None
) -> None:
    """The ACK directory and its immediate parent are custodian-only."""

    ack_dir = os.fspath(ack_dir)
    custody = {"security": security, "custodian_sid": custodian_sid}
    require_custodian_path(ack_dir, directory=True, **custody)
    parent = os.path.dirname(os.path.abspath(ack_dir))
    require_custodian_path(parent, directory=True, **custody)
    if os.name == "posix" and security is None:
        expected = os.geteuid() if owner_uid is None else owner_uid
        if os.stat(ack_dir).st_uid != expected:
            raise ChannelError(f"{ack_dir} is not owned by the custodian")
        if os.stat(parent).st_uid not in (expected, 0):
            raise ChannelError(f"{parent} is not owned by the custodian or root")


def write_exclusive(directory, name: str, value: dict, mode: int) -> None:
    """Write ``name`` atomically inside ``directory``, never through a link."""

    content = json.dumps(value).encode()
    if len(content) > MAX_CHANNEL_BYTES:
        raise ChannelError("channel record exceeds its bound")
    temporary = f".{name}.{secrets.token_hex(16)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY
    directory = os.fspath(directory)
    if os.name == "posix":
        directory_fd = os.open(directory, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
        try:
            descriptor = os.open(temporary, flags, mode, dir_fd=directory_fd)
            try:
                os.write(descriptor, content)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            os.replace(
                temporary, name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd
            )
        finally:
            os.close(directory_fd)
        return
    status = os.lstat(directory)
    if getattr(status, "st_file_attributes", 0) & _REPARSE_POINT:
        raise ChannelError(f"{directory} is a reparse point")
    target = os.path.join(directory, temporary)
    descriptor = os.open(target, flags, mode)
    try:
        os.write(descriptor, content)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.replace(target, os.path.join(directory, name))


def read_bounded(directory, name: str):
    """``(value, stat)`` of one bounded regular JSON file, never via a link."""

    directory = os.fspath(directory)
    flags = os.O_RDONLY | _NOFOLLOW | _NONBLOCK | _BINARY
    try:
        if os.name == "posix":
            directory_fd = os.open(directory, os.O_RDONLY | _DIRECTORY | _NOFOLLOW)
            try:
                descriptor = os.open(name, flags, dir_fd=directory_fd)
            finally:
                os.close(directory_fd)
        else:
            path = os.path.join(directory, name)
            named = os.lstat(path)
            if getattr(named, "st_file_attributes", 0) & _REPARSE_POINT:
                return None, None
            descriptor = os.open(path, flags)
    except OSError:
        return None, None
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode) or status.st_size > MAX_CHANNEL_BYTES:
            return None, status
        content = os.read(descriptor, MAX_CHANNEL_BYTES + 1)
    except OSError:
        return None, None
    finally:
        os.close(descriptor)
    try:
        value = json.loads(content)
    except ValueError:
        return None, status
    if not isinstance(value, dict) or value.get("schema") != STOP_SCHEMA:
        return None, status
    return value, status


def present(directory, name: str) -> bool:
    try:
        os.lstat(os.path.join(os.fspath(directory), name))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def request_stop(request_dir, *, mint_id: str, reason: str) -> str:
    """The request to stop this mint; returns its (diagnostic) nonce."""

    nonce = secrets.token_hex(16)
    try:
        write_exclusive(
            request_dir,
            STOP_REQUEST,
            {
                "schema": STOP_SCHEMA,
                "kind": "request",
                "mint_id": str(mint_id)[:200],
                "nonce": nonce,
                "reason": str(reason)[:500],
            },
            0o600,
        )
    except FileExistsError:
        pass  # a stop is already requested; the launcher honours either
    return nonce


def record_admitted(request_dir, *, mint_id: str) -> None:
    write_exclusive(
        request_dir,
        ADMITTED,
        {"schema": STOP_SCHEMA, "kind": "admitted", "mint_id": str(mint_id)[:200]},
        0o600,
    )


def read_stopped(
    ack_dir,
    *,
    mint_id: str,
    owner_uid: int | None = None,
    security=None,
    custodian_sid=None,
):
    """The custodian's acknowledgement for exactly this mint, or None."""

    custody = {"security": security, "custodian_sid": custodian_sid}
    try:
        require_ack_directory(ack_dir, owner_uid=owner_uid, **custody)
        require_custodian_path(
            os.path.join(os.fspath(ack_dir), STOPPED), directory=False, **custody
        )
    except OSError:
        return None
    value, status = read_bounded(ack_dir, STOPPED)
    if value is None or status is None:
        return None
    if os.name == "posix" and security is None:
        if status.st_uid != os.stat(os.fspath(ack_dir)).st_uid:
            return None
    if value.get("kind") != "stopped" or value.get("mint_id") != mint_id:
        return None
    return value


def wait_for_stopped(ack_dir, *, mint_id: str, poll_seconds: float = 0.05, **custody):
    """Return only once the custodian acknowledged this mint (no timeout)."""

    while True:
        value = read_stopped(ack_dir, mint_id=mint_id, **custody)
        if value is not None:
            return value
        time.sleep(poll_seconds)


def _never() -> None:
    while True:
        time.sleep(3600)


def hook_main(argv: list[str], *, environ=None) -> int:
    """The root hook wrapper: admit only on the admission child's exit 0.

    ``hook --request-dir DIR --ack-dir DIR --ack-owner-uid UID (POSIX)
    [--ack-custodian-sid SID (NT)] --timeout SECONDS -- <admission command...>``.
    Every other outcome requests the stop and returns only after the custodian
    acknowledgement for this exact mint.
    """

    environ = os.environ if environ is None else environ
    try:
        separator = argv.index("--")
        options, command = argv[:separator], argv[separator + 1 :]
        values = dict(zip(options[0::2], options[1::2], strict=True))
        request_dir = values["--request-dir"]
        ack_dir = values["--ack-dir"]
        owner = values.get("--ack-owner-uid")
        owner_uid = None if owner is None else int(owner)
        custodian_sid = values.get("--ack-custodian-sid")
        timeout = float(values["--timeout"])
        mint_id = environ[MINT_ENVIRONMENT]
        if not command or timeout <= 0 or not mint_id:
            raise ValueError("incomplete hook invocation")
    except BaseException:  # noqa: BLE001 - unusable: no acknowledgement can match
        _never()
        return 2
    try:
        status = subprocess.run(command, timeout=timeout, check=False).returncode
        reason = f"admission exited {status}"
    except subprocess.TimeoutExpired:
        status, reason = None, f"admission exceeded {timeout:g}s"
    except BaseException as exc:  # noqa: BLE001 - every non-admission fail-stops
        status, reason = None, f"admission could not run: {type(exc).__name__}"
    if status == 0:
        return 0
    try:
        request_stop(request_dir, mint_id=mint_id, reason=reason)
    except BaseException:  # noqa: BLE001 - still wait for the acknowledgement
        pass
    wait_for_stopped(
        ack_dir, mint_id=mint_id, owner_uid=owner_uid, custodian_sid=custodian_sid
    )
    return 1


if __name__ == "__main__":
    if sys.argv[1:2] != ["hook"]:
        raise SystemExit("usage: release_runner_channel.py hook ...")
    raise SystemExit(hook_main(sys.argv[2:]))

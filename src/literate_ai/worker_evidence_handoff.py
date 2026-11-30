"""Bound handoff of a worker gate's E4 evidence to the release controller.

A worker release gate records its E4 gate nodes in its own evidence ledger, in
the reserved release checkout on the worker. This owner moves exactly that run's
evidence back to the controller, bound to ONE reservation (its token is the
nonce). There is never a "latest ledger" fetch.

1. **Overlay** (controller). ``instrumentation_overlay`` adds the closed set
   ``OVERLAY_VARIABLES``, only when the controller requests the handoff:
   - the receipt-evidence flag;
   - the nonce;
   - the checkout-relative, token-named archive path;
   - the declared invocation.
   Nothing else from the ambient environment is copied.
2. **Producer** (worker, during the gate, in the reserved checkout).
   ``produce_from_environment`` writes a deterministic ``tar.gz`` of exactly
   THIS gate run's evidence directory, plus ``handoff.json``. The manifest
   binds, under the nonce:
   - the head and the suite, gates and gate pins;
   - the run id and state;
   - every member's digest;
   - BOTH invocations: the declared one, received verbatim from the
     controller, and the actual one (``sys.executable`` and ``sys.argv``).
   The two invocations are different representations and are never asserted
   byte-equal. The archive is written atomically and never overwritten. A
   failure never changes the gate's exit status.
3. **Seal** (worker wrapper, still under the reservation). The archive's
   sha256 and size, or ``absent``, are written to stderr immediately before
   the terminal receipt (``ReleaseWorkerCheckout.gate``).
4. **Retrieval, verification and readback** (controller).
   - Only the exact token-named file is downloaded, with the sealed digest.
   - Every bound is checked BEFORE any member is read: compressed bytes,
     expanded bytes, per-member bytes, member count and manifest size, plus
     duplicate, special, link and traversal members.
   - ``verify_worker_evidence`` returns ``verified``, ``refused:<code>``
     (FAIL) or ``unknown:<code>`` (UNKNOWN).
   - ``reverify_attached_evidence`` re-reads the retained archive through its
     content-addressed locator and repeats EVERY check. A stored "verified"
     label is never trusted by itself.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tarfile
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

HANDOFF_SCHEMA = "literate-ai/worker-evidence-handoff@1"
HANDOFF_MANIFEST = "handoff.json"
# Bounds, all checked before any member content is read.
MAXIMUM_COMPRESSED_BYTES = 64 * 1024 * 1024
MAXIMUM_EXPANDED_BYTES = 256 * 1024 * 1024
MAXIMUM_MEMBER_BYTES = 64 * 1024 * 1024
MAXIMUM_MEMBERS = 4096
MAXIMUM_MANIFEST_BYTES = 4 * 1024 * 1024
RECEIPT_EVIDENCE_VARIABLE = "LITAI_RECEIPT_EVIDENCE"
NONCE_VARIABLE = "LITAI_WORKER_EVIDENCE_NONCE"
HANDOFF_VARIABLE = "LITAI_WORKER_EVIDENCE_HANDOFF"
INVOCATION_VARIABLE = "LITAI_WORKER_EVIDENCE_INVOCATION"
# The ONLY variables this owner adds to a worker gate's environment.
OVERLAY_VARIABLES = (
    RECEIPT_EVIDENCE_VARIABLE,
    NONCE_VARIABLE,
    HANDOFF_VARIABLE,
    INVOCATION_VARIABLE,
)
SEAL_PREFIX = "litai-worker-evidence"
LEDGER_NAME = "ledger.ndjson"
# Reviewed handoff routes: E4 suite -> the gate runner whose own process
# produces the archive (the ACTUAL invocation's script).
HANDOFF_ROUTES: Mapping[str, str] = {
    "windows-release-gate": "scripts/windows_release_gate.py",
    "release-check": "scripts/run_checkpointed_gates.py",
}
_TOKEN = re.compile(r"[0-9a-f]{32}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_MANIFEST_KEYS = frozenset(
    {
        "schema",
        "nonce",
        "head",
        "declared_invocation",
        "actual_invocation",
        "suite",
        "gates",
        "gate_pins",
        "run_id",
        "run_state",
        "files",
    }
)


class WorkerEvidenceError(ValueError):
    """A refused handoff; ``code`` names the failed check."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


def handoff_relative(token: str) -> str:
    """The archive path relative to the reserved checkout (the gate's cwd)."""

    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise WorkerEvidenceError("nonce", "the nonce is a reservation token")
    return f".git/litai-evidence-{token}.tar.gz"


def handoff_path(checkout_directory: str, token: str) -> str:
    """The exact token-named archive path inside one reserved checkout."""

    return f"{checkout_directory.rstrip('/')}/{handoff_relative(token)}"


def instrumentation_overlay(
    *, token: str, declared_invocation: Sequence[str]
) -> dict[str, str]:
    """The reviewed worker instrumentation for ONE requested handoff."""

    return {
        RECEIPT_EVIDENCE_VARIABLE: "enabled",
        NONCE_VARIABLE: token,
        HANDOFF_VARIABLE: handoff_relative(token),
        INVOCATION_VARIABLE: json.dumps(list(declared_invocation)),
    }


def _sha256(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _archive(members: Sequence[tuple[str, bytes]]) -> bytes:
    """A deterministic tar.gz: sorted names, fixed metadata, regular files only."""

    import gzip

    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, content in sorted(members):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(content))
    return gzip.compress(raw.getvalue(), mtime=0)


def build_worker_evidence(
    run_root: Path,
    *,
    nonce: str,
    head: str,
    declared_invocation: Sequence[str],
    actual_invocation: Mapping[str, object],
    suite: str,
    gates: Sequence[str],
    gate_pins: Mapping[str, str],
    run_id: str,
    run_state: str,
) -> bytes:
    """The archive bytes of exactly ``run_root`` plus its ``handoff.json``."""

    root = Path(run_root)
    # Every shape and bound is checked from lstat BEFORE any file is read.
    planned: list[tuple[str, Path, int]] = []
    total = 0
    for path in sorted(root.rglob("*")):
        metadata = path.lstat()
        mode = metadata.st_mode
        if stat.S_ISDIR(mode):
            if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                raise WorkerEvidenceError("shape", "a special directory")
            continue
        if not stat.S_ISREG(mode):
            raise WorkerEvidenceError("shape", "a link, device or fifo in the run")
        if len(planned) + 1 >= MAXIMUM_MEMBERS:
            raise WorkerEvidenceError("bounds", "too many evidence files")
        if metadata.st_size > MAXIMUM_MEMBER_BYTES:
            raise WorkerEvidenceError("bounds", "an evidence file is too large")
        total += metadata.st_size
        if total > MAXIMUM_EXPANDED_BYTES - MAXIMUM_MANIFEST_BYTES:
            raise WorkerEvidenceError("bounds", "the evidence run is too large")
        relative = path.relative_to(root).as_posix()
        planned.append((f"run/{relative}", path, metadata.st_size))
    members: list[tuple[str, bytes]] = []
    for name, path, size in planned:
        content = path.read_bytes()
        if len(content) != size:
            raise WorkerEvidenceError("shape", "an evidence file changed while read")
        members.append((name, content))
    manifest = {
        "schema": HANDOFF_SCHEMA,
        "nonce": nonce,
        "head": head,
        "declared_invocation": list(declared_invocation),
        "actual_invocation": dict(actual_invocation),
        "suite": suite,
        "gates": list(gates),
        "gate_pins": dict(gate_pins),
        "run_id": run_id,
        "run_state": run_state,
        "files": [
            {"path": name, "sha256": _sha256(content), "bytes": len(content)}
            for name, content in sorted(members)
        ],
    }
    encoded = json.dumps(manifest, sort_keys=True).encode("utf-8")
    if len(encoded) > MAXIMUM_MANIFEST_BYTES:
        raise WorkerEvidenceError("bounds", "the handoff manifest is too large")
    members.append((HANDOFF_MANIFEST, encoded))
    content = _archive(members)
    if len(content) > MAXIMUM_COMPRESSED_BYTES:
        raise WorkerEvidenceError("bounds", "the evidence handoff exceeds its bound")
    return content


def write_worker_evidence(destination: str | Path, content: bytes) -> None:
    """Write once, atomically; an existing destination is a refusal."""

    target = Path(destination)
    if target.exists() or target.is_symlink():
        raise WorkerEvidenceError("shape", "the evidence handoff already exists")
    temporary = target.with_name(target.name + ".partial")
    with open(temporary, "xb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.link(temporary, target)  # never replaces an existing file
    os.unlink(temporary)


def produce_from_environment(
    run_root: Path,
    *,
    head: str,
    suite: str,
    gates: Sequence[str],
    gate_pins: Mapping[str, str],
    run_id: str,
    run_state: str,
    environment: Mapping[str, str] | None = None,
    executable: str | None = None,
    argv: Sequence[str] | None = None,
) -> bool:
    """The worker producer call; returns whether an archive was written.

    Acts only when the handoff variables are present. Any failure leaves no
    archive (the controller reads that as UNKNOWN) and never raises.
    """

    import sys

    configured = os.environ if environment is None else environment
    nonce = configured.get(NONCE_VARIABLE)
    destination = configured.get(HANDOFF_VARIABLE)
    declared = configured.get(INVOCATION_VARIABLE)
    if not nonce or not destination or not declared:
        return False
    try:
        declared_invocation = json.loads(declared)
        content = build_worker_evidence(
            run_root,
            nonce=nonce,
            head=head,
            declared_invocation=declared_invocation,
            actual_invocation={
                "executable": sys.executable if executable is None else executable,
                "argv": list(sys.argv if argv is None else argv),
                "runtime": {
                    "implementation": sys.implementation.name,
                    "version": list(sys.version_info[:3]),
                },
            },
            suite=suite,
            gates=gates,
            gate_pins=gate_pins,
            run_id=run_id,
            run_state=run_state,
        )
        write_worker_evidence(destination, content)
    except Exception as exc:  # noqa: BLE001 - the handoff never changes the gate
        _write_producer_error(
            destination, exc.code if isinstance(exc, WorkerEvidenceError) else "error"
        )
        return False
    return True


_PRODUCER_ERROR = re.compile(r"[a-z-]{1,32}\Z")


def _write_producer_error(destination: str, code: str) -> None:
    """Leave the producer's refusal code next to the (absent) archive; best effort."""

    try:
        if _PRODUCER_ERROR.fullmatch(code):
            with open(f"{destination}.error", "x", encoding="ascii") as handle:
                handle.write(code)
    except OSError:
        pass


def produce_for_run(
    run,
    *,
    suite: str,
    gates: Sequence[str],
    run_state: str,
    environment: Mapping[str, str] | None = None,
) -> bool:
    """The ONE producer call of a worker gate runner, after its run closed.

    Reads the head with ``git rev-parse HEAD`` in the run's project, and the
    gate pins from the run's own ``release/gate/<suite>/<gate>`` nodes. With no
    handoff variables it returns False before doing anything, so the gate's
    behaviour and output are unchanged. It never raises.
    """

    configured = os.environ if environment is None else environment
    if not all(configured.get(name) for name in OVERLAY_VARIABLES[1:]):
        return False
    try:
        import subprocess

        run_root = Path(run.root).resolve()
        head = subprocess.run(
            ("git", "rev-parse", "HEAD"),
            cwd=Path.cwd(),
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        ).stdout.strip()
        nodes = {
            node.get("path"): node
            for node in run.reduced().get("nodes", [])
            if isinstance(node, dict)
        }
        pins = {}
        for gate in gates:
            node = nodes.get(f"release/gate/{suite}/{gate}") or {}
            pin = (node.get("pins") or {}).get("pin")
            if isinstance(pin, str):
                pins[gate] = pin
        return produce_from_environment(
            run_root,
            head=head,
            suite=suite,
            gates=gates,
            gate_pins=pins,
            run_id=str(run.run_id),
            run_state=run_state,
            environment=configured,
        )
    except Exception:  # noqa: BLE001 - the handoff never changes the gate
        return False


def parse_seal(stderr: bytes, token: str) -> tuple[str, int] | str | None:
    """The sealed ``(digest, bytes)``, ``"absent"``, or None without a seal.

    The seal must be the LAST non-empty stderr line (immediately before the
    already-removed terminal receipt) and name exactly ``token``.
    """

    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if line]
    if not lines:
        return None
    words = lines[-1].split()
    if len(words) < 3 or words[0] != SEAL_PREFIX or words[1] != token:
        return None
    if words[2:] == ["absent"]:
        return "absent"
    if len(words) == 4 and words[2] == "absent" and _PRODUCER_ERROR.fullmatch(words[3]):
        return f"absent:{words[3]}"
    if (
        len(words) == 4
        and _DIGEST.fullmatch(words[2])
        and words[3].isdigit()
        and 0 < int(words[3]) <= MAXIMUM_COMPRESSED_BYTES
    ):
        return words[2], int(words[3])
    return None


LOG_SEAL_PREFIX = "litai-gate-logs"


def parse_log_seal(
    stderr: bytes, token: str, *, handoff_sealed: bool
) -> dict[str, tuple[str, int]] | None:
    """The D74 gate-log seal for ``token``: per stream ``(digest|absent|oversize, n)``.

    It is read at ONE exact position. The wrapper writes it after the gate's own
    stderr tail, followed only by the handoff seal (when a handoff was
    requested) and the already-removed receipt. So it is the line directly
    before the handoff seal, or else the last non-empty line. A line the gate
    printed always precedes it and is never taken for the seal. None when that
    line is not a valid seal for ``token``.
    """

    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if line]
    position = (
        2 if handoff_sealed and lines and lines[-1].startswith(SEAL_PREFIX + " ") else 1
    )
    if len(lines) < position:
        return None
    words = lines[-position].split()
    if len(words) != 6 or words[0] != LOG_SEAL_PREFIX or words[1] != token:
        return None
    seal: dict[str, tuple[str, int]] = {}
    for stream, (state, size) in zip(
        ("stdout", "stderr"),
        ((words[2], words[3]), (words[4], words[5])),
        strict=True,
    ):
        if not size.isdigit():
            return None
        if state in {"absent", "oversize"} or _DIGEST.fullmatch(state):
            seal[stream] = (state, int(size))
        else:
            return None
    return seal


# D77: the native exit status of one worker step, sealed in its terminal marker.
EXIT_MARKER_PREFIX = "litai-worker-exit@1"
_INT32_TEXT = re.compile(r"(?:0|-?[1-9][0-9]{0,9})\Z")
_INT32_MIN, _INT32_MAX = -(2**31), 2**31 - 1


def split_worker_exit(
    stderr: bytes, token: str, stage: str
) -> tuple[int | None, bytes, str]:
    """Split the terminal exit marker off ``stderr``.

    Returns ``(native, rest, reason)``. ``native`` is the canonical signed 32-bit
    code from the marker, or None when the marker is missing, malformed, for
    another token or stage, or duplicated at the terminal position; ``reason``
    then names why and ``rest`` is ``stderr`` unchanged. The marker is read only
    at its exact position (the last line), so a marker-shaped line printed
    earlier by the gate itself is never taken for it.
    """

    if not stderr.endswith(b"\n"):
        return None, stderr, "missing"
    body = stderr[:-1]
    cut = body.rfind(b"\n")
    line = body[cut + 1 :]
    try:
        words = line.decode("ascii").split(" ")
    except UnicodeDecodeError:
        return None, stderr, "malformed"
    if not words or words[0] != EXIT_MARKER_PREFIX:
        return None, stderr, "missing"
    if len(words) != 4 or words[1] != token or words[2] != stage:
        return None, stderr, "foreign"
    if not _INT32_TEXT.fullmatch(words[3]):
        return None, stderr, "malformed"
    native = int(words[3])
    if not _INT32_MIN <= native <= _INT32_MAX:
        return None, stderr, "malformed"
    rest = stderr[: cut + 1] if cut >= 0 else b""
    if cut < 0 or not rest.endswith(b"\n"):
        # The wrapper always writes the marker on a fresh line.
        return None, stderr, "malformed"
    rest = rest[:-1]
    previous = [item for item in rest.split(b"\n") if item.strip()][-1:]
    if previous and previous[0].strip().startswith(
        (EXIT_MARKER_PREFIX + " ").encode("ascii")
    ):
        return None, stderr, "duplicate"
    return native, rest, "ok"


def resolve_worker_exit(native: int | None, returncode: int) -> int | None:
    """The logical exit status from the marker and the SSH rc (truth table).

    - marker 0 requires SSH rc 0;
    - a nonzero marker k accepts rc 1 (a default shell such as PowerShell -c
      collapses every failure to 1), rc k when 1 <= k <= 254, or rc k mod 256
      when that is 2..254 (an 8-bit truncating transport);
    - SSH 255 (transport failure), a contradiction or no marker -> None
      (UNKNOWN). UNKNOWN is never a pass.
    """

    if native is None or returncode == 255:
        return None
    if native == 0:
        return 0 if returncode == 0 else None
    allowed = {1}
    if 1 <= native <= 254:
        allowed.add(native)
    if 2 <= native % 256 <= 254:
        allowed.add(native % 256)
    return native if returncode in allowed else None


GATE_EXECUTABLE_PREFIX = "litai-gate-executable"
GATE_EXECUTABLE_REFUSED_PREFIX = "litai-gate-executable-refused"


_WINDOWS_ABSOLUTE = re.compile(r"[A-Za-z]:\\[^\x00-\x1f\"*?<>|]{1,1024}\Z")


def parse_gate_executable(stderr: bytes, token: str) -> str | None:
    """W2: the absolute interpreter the Windows wrapper bound, from its FIRST line.

    None when the line is missing, names another token, or is not one absolute
    drive path (the caller treats that as a missing REQUIRED binding).
    """

    first = stderr.split(b"\n", 1)[0].decode("utf-8", "replace").rstrip("\r")
    words = first.split(" ", 2)
    if (
        len(words) == 3
        and words[0] == GATE_EXECUTABLE_PREFIX
        and words[1] == token
        and _WINDOWS_ABSOLUTE.fullmatch(words[2])
    ):
        return words[2]
    return None


def parse_gate_executable_refusal(stderr: bytes, token: str) -> str | None:
    """W2: the refusal reason, read only directly before the released receipt."""

    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if line]
    if not lines:
        return None
    words = lines[-1].split(" ")
    if (
        len(words) == 3
        and words[0] == GATE_EXECUTABLE_REFUSED_PREFIX
        and words[1] == token
        and re.fullmatch(r"[a-z-]{1,32}", words[2])
    ):
        return words[2]
    return None


@dataclass(frozen=True)
class WorkerEvidence:
    """The typed outcome of one handoff, with its content-addressed locator."""

    state: str
    digest: str | None = None
    locator: Mapping[str, str] | None = None
    manifest: Mapping[str, object] = field(default_factory=dict)

    @property
    def verified(self) -> bool:
        return self.state == "verified"

    def to_record(self) -> dict[str, object]:
        record: dict[str, object] = {"state": self.state, "digest": self.digest}
        if self.locator is not None:
            record["locator"] = dict(self.locator)
        return record


def _bounded_members(content: bytes) -> dict[str, bytes]:
    """Members of a bounded tar.gz; every bound is checked before any read."""

    if len(content) > MAXIMUM_COMPRESSED_BYTES:
        raise WorkerEvidenceError("bounds", "the archive exceeds its compressed bound")
    inflater = zlib.decompressobj(wbits=31)
    try:
        raw = inflater.decompress(content, MAXIMUM_EXPANDED_BYTES + 1)
    except zlib.error as exc:
        raise WorkerEvidenceError("shape", "the handoff is not a gzip stream") from exc
    if len(raw) > MAXIMUM_EXPANDED_BYTES or inflater.unconsumed_tail:
        raise WorkerEvidenceError("bounds", "the archive exceeds its expanded bound")
    if not inflater.eof or inflater.unused_data:
        raise WorkerEvidenceError("shape", "the gzip stream is truncated or padded")
    members: dict[str, bytes] = {}
    try:
        archive = tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
    except tarfile.TarError as exc:
        raise WorkerEvidenceError("shape", "the handoff is not a tar archive") from exc
    with archive:
        # Pass 1: every header is checked before ANY member is read.
        planned: list[tarfile.TarInfo] = []
        names: set[str] = set()
        while True:
            try:
                info = archive.next()
            except tarfile.TarError as exc:
                raise WorkerEvidenceError("shape", "a damaged tar header") from exc
            if info is None:
                break
            if len(planned) + 1 > MAXIMUM_MEMBERS:
                raise WorkerEvidenceError("bounds", "too many archive members")
            name = info.name
            path = PurePosixPath(name)
            if (
                not info.isreg()
                or "\\" in name
                or path.is_absolute()
                or any(part in {"", ".", ".."} for part in path.parts)
            ):
                raise WorkerEvidenceError("shape", "a special or unsafe member")
            if name in names:
                raise WorkerEvidenceError("shape", "a duplicate archive member")
            limit = (
                MAXIMUM_MANIFEST_BYTES
                if name == HANDOFF_MANIFEST
                else MAXIMUM_MEMBER_BYTES
            )
            if info.size > limit:
                raise WorkerEvidenceError("bounds", "an archive member is too large")
            names.add(name)
            planned.append(info)
        # Pass 2: read the planned members.
        for info in planned:
            extracted = archive.extractfile(info)
            members[info.name] = b"" if extracted is None else extracted.read(info.size)
    return members


def _normalized_script(path: object) -> str:
    return str(path).replace("\\", "/")


MINIMUM_WORKER_PYTHON = (3, 11)
# The admitted FULL-suite argument shape of each route's actual gate runner.
_POSIX_GATE_OPTIONS = frozenset({"--state", "--suite", "--make"})


def _require_full_posix_arguments(arguments: list[str], gates: Sequence[str]) -> None:
    """``gates [--state S] [--suite release-check] [--make M] <every gate>``."""

    if not arguments or arguments[0] != "gates":
        raise WorkerEvidenceError("invocation", "not the gates runner")
    index, positional = 1, []
    while index < len(arguments):
        item = arguments[index]
        if item.startswith("-"):
            if item not in _POSIX_GATE_OPTIONS or index + 1 >= len(arguments):
                raise WorkerEvidenceError("invocation", f"unreviewed option {item}")
            if item == "--suite" and arguments[index + 1] != "release-check":
                raise WorkerEvidenceError("invocation", "another gate suite")
            index += 2
            continue
        positional.append(item)
        index += 1
    if positional != list(gates):
        raise WorkerEvidenceError("invocation", "a subset or reordered gate run")


def _require_invocations(
    manifest, *, declared: Sequence[str], suite: str, gates: Sequence[str]
) -> None:
    """Bind the declared AND the actual invocation; never equate them.

    The actual one must be the route's reviewed runner, run as the admitted
    FULL suite (no subset or filtering argument), on a CPython runtime at
    least the worker template's minimum.
    """

    if manifest["declared_invocation"] != list(declared):
        raise WorkerEvidenceError("invocation", "another declared invocation")
    actual = manifest["actual_invocation"]
    script = HANDOFF_ROUTES.get(suite)
    if (
        script is None
        or type(actual) is not dict
        or set(actual) != {"executable", "argv", "runtime"}
        or type(actual["executable"]) is not str
        or not actual["executable"]
        or type(actual["argv"]) is not list
        or not actual["argv"]
        or not all(type(item) is str for item in actual["argv"])
        or type(actual["runtime"]) is not dict
    ):
        raise WorkerEvidenceError("invocation", "the actual invocation is malformed")
    runtime = actual["runtime"]
    version = runtime.get("version")
    if (
        runtime.get("implementation") != "cpython"
        or type(version) is not list
        or len(version) != 3
        or not all(type(part) is int for part in version)
        or tuple(version[:2]) < MINIMUM_WORKER_PYTHON
    ):
        raise WorkerEvidenceError("invocation", "an unadmitted worker runtime")
    entry = _normalized_script(actual["argv"][0])
    if entry != script and not entry.endswith("/" + script):
        raise WorkerEvidenceError(
            "invocation", "the actual gate runner is not the route's reviewed script"
        )
    arguments = actual["argv"][1:]
    if suite == "windows-release-gate":
        # The admitted Windows gate is every step: no --steps or filters.
        if arguments:
            raise WorkerEvidenceError("invocation", "a filtered Windows gate run")
    else:
        _require_full_posix_arguments(arguments, gates)


def verify_worker_evidence(
    content: bytes,
    *,
    seal_digest: str,
    nonce: str,
    head: str,
    declared_invocation: Sequence[str],
    suite: str,
    gates: Sequence[str],
    gate_pins: Mapping[str, str],
    locator: Mapping[str, str] | None = None,
) -> WorkerEvidence:
    """Verify one archive against this dispatch's own expectations.

    ``gate_pins`` are the pins the CONTROLLER resolved for the same head.
    """

    digest = _sha256(content)
    try:
        if digest != seal_digest:
            raise WorkerEvidenceError("digest", "the archive is not the sealed one")
        members = _bounded_members(content)
        raw = members.pop(HANDOFF_MANIFEST, None)
        if raw is None:
            raise WorkerEvidenceError("shape", "the archive has no handoff.json")
        manifest = json.loads(raw)
        if type(manifest) is not dict or set(manifest) != _MANIFEST_KEYS:
            raise WorkerEvidenceError("shape", "handoff.json has unexpected keys")
        if manifest["schema"] != HANDOFF_SCHEMA:
            raise WorkerEvidenceError("shape", "handoff.json has another schema")
        if manifest["nonce"] != nonce:
            raise WorkerEvidenceError("nonce", "the archive belongs to another run")
        if manifest["head"] != head:
            raise WorkerEvidenceError("head", "the archive was made at another head")
        _require_invocations(
            manifest, declared=declared_invocation, suite=suite, gates=gates
        )
        if manifest["suite"] != suite or manifest["gates"] != list(gates):
            raise WorkerEvidenceError("pins", "another gate suite or sequence")
        if manifest["gate_pins"] != dict(gate_pins):
            raise WorkerEvidenceError("pins", "the gate pins differ")
        listed = {
            item["path"]: (item["sha256"], item["bytes"])
            for item in manifest["files"]
            if type(item) is dict
        }
        if listed != {
            name: (_sha256(data), len(data)) for name, data in members.items()
        }:
            raise WorkerEvidenceError("shape", "the member list does not match")
        _require_ledger(members, manifest, suite=suite, gates=gates, pins=gate_pins)
    except WorkerEvidenceError as exc:
        return WorkerEvidence(f"refused:{exc.code}", digest, locator)
    except (ValueError, TypeError, KeyError) as exc:
        return WorkerEvidence(f"refused:shape:{type(exc).__name__}", digest, locator)
    return WorkerEvidence("verified", digest, locator, manifest)


def _require_ledger(members, manifest, *, suite, gates, pins) -> None:
    """Every E4 node of this run is present, passed and pinned as expected."""

    if manifest["run_state"] != "passed":
        raise WorkerEvidenceError("ledger", "the worker run did not pass")
    ledger = members.get(f"run/{LEDGER_NAME}")
    if ledger is None:
        raise WorkerEvidenceError("ledger", "the archive has no ledger")
    from .evidence_ledger import EVIDENCE_LEDGER_SCHEMA, EVIDENCE_NODE_SCHEMA

    nodes: dict[str, dict] = {}
    try:
        lines = ledger.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise WorkerEvidenceError("ledger", "the ledger is not UTF-8") from exc
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise WorkerEvidenceError("ledger", "a ledger line is not JSON") from exc
        if type(record) is not dict:
            raise WorkerEvidenceError("ledger", "a ledger line is not an object")
        schema = record.get("schema")
        if schema not in {EVIDENCE_LEDGER_SCHEMA, EVIDENCE_NODE_SCHEMA}:
            raise WorkerEvidenceError("ledger", "a ledger line of another schema")
        if record.get("run_id") != manifest["run_id"]:
            raise WorkerEvidenceError("ledger", "a record of another run")
        if schema == EVIDENCE_NODE_SCHEMA:
            if (
                type(record.get("node_id")) is not str
                or type(record.get("path")) is not str
                or type(record.get("state")) is not str
                or type(record.get("pins")) is not dict
            ):
                raise WorkerEvidenceError("ledger", "a malformed node record")
            # The reducer's rule: the last record of a node is its state.
            nodes[record["node_id"]] = record
    by_path = {node.get("path"): node for node in nodes.values()}
    for gate in gates:
        node = by_path.get(f"release/gate/{suite}/{gate}")
        if (
            node is None
            or node.get("state") != "passed"
            or (node.get("pins") or {}).get("pin") != pins.get(gate)
        ):
            raise WorkerEvidenceError("ledger", f"gate {gate} is not a passed node")


_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,255}\Z")


def _read_contained(evidence_root: Path, locator: Mapping[str, str]) -> bytes | str:
    """The locator's bytes, contained in ``evidence_root``; else an outcome state.

    Every component must be one plain name (no separator, dot component or
    traversal). The ancestors are validated by the repository's safe-directory
    owner (no link or reparse point), canonical containment is required, and
    the leaf is opened without following a link and bounded.
    """

    from ._filesystem import UnsafeFilesystemPathError, require_safe_directory

    components = (locator["run_id"], locator["node_id"], locator["path"])
    if not all(_COMPONENT.fullmatch(item) for item in components) or any(
        item in {".", ".."} for item in components
    ):
        return "refused:path"
    root = Path(os.path.abspath(evidence_root))
    directory = root / locator["run_id"] / locator["node_id"]
    try:
        require_safe_directory(directory)
        if os.path.realpath(directory) != os.path.join(
            os.path.realpath(root), locator["run_id"], locator["node_id"]
        ):
            return "refused:path"
        descriptor = os.open(
            directory / locator["path"],
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
        )
    except UnsafeFilesystemPathError:
        return "refused:path"
    except FileNotFoundError:
        return "unknown:readback"
    except OSError:
        return "refused:path"
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            return "refused:path"
        if metadata.st_size > MAXIMUM_COMPRESSED_BYTES:
            return "refused:bounds"
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            content = handle.read(MAXIMUM_COMPRESSED_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(content) > MAXIMUM_COMPRESSED_BYTES:
        return "refused:bounds"
    return content


def reverify_attached_evidence(
    evidence_root: Path,
    entry: Mapping[str, object],
    *,
    head: str,
    declared_invocation: Sequence[str],
    suite: str,
    gates: Sequence[str],
    gate_pins: Mapping[str, str],
) -> WorkerEvidence:
    """Readback: re-read the retained archive by its locator and redo EVERY check.

    ``entry`` is a record's ``evidence_handoff``. Its ``state`` label is not
    trusted. A missing or unreadable archive is ``unknown:readback``.
    """

    locator = entry.get("locator")
    digest = entry.get("digest")
    if (
        type(locator) is not dict
        or set(locator) != {"run_id", "node_id", "path", "nonce"}
        or not all(type(value) is str for value in locator.values())
        or type(digest) is not str
    ):
        return WorkerEvidence("unknown:readback", None)
    content = _read_contained(evidence_root, locator)
    if isinstance(content, str):
        return WorkerEvidence(content, digest, locator)
    return verify_worker_evidence(
        content,
        seal_digest=digest,
        nonce=locator["nonce"],
        head=head,
        declared_invocation=declared_invocation,
        suite=suite,
        gates=gates,
        gate_pins=gate_pins,
        locator=locator,
    )


__all__ = [
    "HANDOFF_ROUTES",
    "HANDOFF_SCHEMA",
    "HANDOFF_VARIABLE",
    "INVOCATION_VARIABLE",
    "MAXIMUM_COMPRESSED_BYTES",
    "MAXIMUM_EXPANDED_BYTES",
    "MAXIMUM_MANIFEST_BYTES",
    "MAXIMUM_MEMBERS",
    "MAXIMUM_MEMBER_BYTES",
    "NONCE_VARIABLE",
    "OVERLAY_VARIABLES",
    "RECEIPT_EVIDENCE_VARIABLE",
    "EXIT_MARKER_PREFIX",
    "SEAL_PREFIX",
    "WorkerEvidence",
    "WorkerEvidenceError",
    "build_worker_evidence",
    "handoff_path",
    "handoff_relative",
    "instrumentation_overlay",
    "parse_gate_executable",
    "parse_gate_executable_refusal",
    "parse_log_seal",
    "parse_seal",
    "produce_for_run",
    "produce_from_environment",
    "resolve_worker_exit",
    "reverify_attached_evidence",
    "split_worker_exit",
    "verify_worker_evidence",
    "write_worker_evidence",
]

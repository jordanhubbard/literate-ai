"""Cargo configuration custody for real-native Cargo test modules.

Cargo merges every ``.cargo/config(.toml)`` on the physical ancestor chain of its
working directory, whatever ``CARGO_HOME`` says. A worker scratch tree placed
under an operator home therefore inherits that home's Cargo configuration (for
example a ``build.rustc-wrapper``), and the production Rust guards correctly
refuse it. This owner never captures, overrides or relaxes that configuration.

A module opts in with ``LITAI_TEST_NATIVE_CARGO = True``. When its scratch has no
ambient ancestor configuration the worker runs directly, unchanged. Otherwise
the worker runs inside a private, unprivileged user+mount namespace (``bwrap``)
where the unchanged backing scratch is bind-mounted at an empty owned 0700
alias directory whose own ancestor chain holds no Cargo configuration. Bytes
stay on the backing filesystem; the alias is only a mountpoint. The bind exists
solely inside the worker's private namespace and disappears with it. When a
namespace is required but unavailable, custody refuses loudly; it never falls
back to another storage root or to the ambient configuration.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

NATIVE_CARGO_ATTRIBUTE = "LITAI_TEST_NATIVE_CARGO"
CUSTODY_ENVIRONMENT = "LITAI_TEST_NATIVE_CARGO_CUSTODY"
BACKING_ENVIRONMENT = "LITAI_TEST_NATIVE_CARGO_BACKING"
DEVICE_ENVIRONMENT = "LITAI_TEST_NATIVE_CARGO_DEVICE"
ALIAS_PARENT_ENVIRONMENT = "LITAI_TEST_NATIVE_CARGO_ALIAS_PARENT"
RECORD_NAME = "native-cargo-custody.json"
RECORD_SCHEMA = "literate-ai/native-cargo-custody@1"
ALIAS_PREFIX = "litai-nc-"
MAX_FOOTPRINT_ENTRIES = 2_000_000
PROBE_TIMEOUT_SECONDS = 30
SAMPLE_INTERVAL_SECONDS = 2.0
# The only scheduler-side footprint work is this wall-bounded sampler join.
SAMPLER_JOIN_SECONDS = 1.0
_CONFIGURATION_NAMES = ("config", "config.toml")
# Indirection so tests can slow the census without touching shutil.rmtree.
_scandir = os.scandir


class NativeCargoCustodyError(ValueError):
    """Required Cargo custody cannot be established; never a silent skip.

    A ValueError so the runner's existing launch-error path fails the module.
    """


def cargo_configuration_ancestors(path: Path) -> tuple[Path, ...]:
    """Every existing (or dangling) Cargo configuration Cargo would merge."""
    return tuple(
        candidate
        for directory in (path, *path.parents)
        for name in _CONFIGURATION_NAMES
        if os.path.lexists(candidate := directory / ".cargo" / name)
    )


def declares_native_cargo(module: object, cls: type | None = None) -> bool:
    return getattr(module, NATIVE_CARGO_ATTRIBUTE, False) is True or (
        cls is not None and getattr(cls, NATIVE_CARGO_ATTRIBUTE, False) is True
    )


@dataclass(frozen=True)
class NativeCargoCustodyPolicy:
    """Injectable host coordinates; defaults are the real host."""

    alias_parent: Path | None = None
    # None resolves through shutil.which at decision time.
    resolve_tool: Callable[[str], str | None] | None = None
    platform: str = sys.platform

    def selected_alias_parent(self, environment: Mapping[str, str]) -> Path:
        if self.alias_parent is not None:
            return self.alias_parent
        configured = environment.get(ALIAS_PARENT_ENVIRONMENT)
        if configured:
            parent = Path(configured)
            if not parent.is_absolute():
                raise NativeCargoCustodyError(
                    "native-cargo-custody.alias-parent-relative: "
                    + ALIAS_PARENT_ENVIRONMENT
                    + " must be absolute"
                )
            return parent
        # The platform-owned bubblewrap temporary root (the system /tmp on Linux),
        # independent of a TMPDIR placed under an operator home.
        from literate_ai.adapters.user_paths import resolve_host_system_paths

        root = resolve_host_system_paths(
            platform_family="linux"
        ).bubblewrap_temporary_root
        assert root is not None
        return Path(root)


@dataclass
class NativeCargoCustody:
    """One worker's custody: direct, or a private-namespace alias of its scratch."""

    mode: str
    backing: Path
    device: int
    ambient: tuple[Path, ...]
    alias: Path | None = None
    bwrap: str | None = None
    released: bool = False
    footprint: dict[str, object] = field(default_factory=dict)
    peak: dict[str, object] = field(default_factory=dict)
    samples: int = 0
    sampler_abandoned: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)

    @property
    def visible_scratch(self) -> Path:
        return self.alias if self.alias is not None else self.backing

    def command(self, argv: Sequence[str], *, cwd: Path) -> list[str]:
        if self.mode != "namespace":
            return list(argv)
        assert self.alias is not None and self.bwrap is not None
        return _bwrap_command(self.bwrap, self.backing, self.alias, cwd, argv)

    def environment(self) -> dict[str, str]:
        if self.mode != "namespace":
            return {}
        return {
            CUSTODY_ENVIRONMENT: str(self.alias),
            BACKING_ENVIRONMENT: str(self.backing),
            DEVICE_ENVIRONMENT: str(self.device),
        }

    def backing_path(self, value: str) -> str:
        """Map a worker-visible alias path back to its retained backing path."""
        if self.alias is None:
            return value
        alias = str(self.alias)
        if value == alias or value.startswith(alias + os.sep):
            return str(self.backing) + value[len(alias) :]
        return value

    def describe(self) -> dict[str, object]:
        with self._lock:
            return self._describe()

    def _describe(self) -> dict[str, object]:
        return {
            "schema": RECORD_SCHEMA,
            "mode": self.mode,
            "backing": str(self.backing),
            "alias": None if self.alias is None else str(self.alias),
            "device": self.device,
            "ambient_configuration": [str(path) for path in self.ambient],
            "alias_released": self.released,
            # Footprints come only from the owned sampler: "footprint" is its last
            # finished pass and "peak_footprint" the largest; both are sampled
            # lower bounds, and a pass bounded by entries or time says so.
            "footprint_basis": "sampled-lower-bound",
            "footprint": dict(self.footprint),
            "peak_footprint": dict(self.peak),
            "footprint_samples": self.samples,
            "sampler_abandoned": self.sampler_abandoned,
        }

    def write_record(self, directory: Path) -> None:
        self.write_record_file(directory / RECORD_NAME)

    def write_record_file(self, path: Path) -> None:
        path.write_text(
            json.dumps(self.describe(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def start_sampler(self, *, interval: float = SAMPLE_INTERVAL_SECONDS) -> None:
        """Own peak sampling on a separate thread, never in the scheduler loop."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._sample_loop,
            args=(interval,),
            name="litai-native-cargo-census",
            daemon=True,
        )
        self._thread.start()

    def _sample_loop(self, interval: float) -> None:
        while not self._stop.is_set():
            try:
                self.measure(stop=self._stop)
            except Exception:  # noqa: BLE001 - a census never fails a worker
                pass
            self._stop.wait(interval)

    def stop_sampler(self, *, timeout: float) -> bool:
        """Stop and join the sampler within ``timeout``; report abandonment."""
        self._stop.set()
        thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        if thread.is_alive():
            with self._lock:
                self.sampler_abandoned = True
            return False
        return True

    def measure(
        self,
        *,
        budget: float | None = None,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> dict[str, object] | None:
        """Bounded, non-following census of the backing scratch.

        ``budget`` bounds wall time (checked between entries and directories);
        a pass interrupted by ``stop`` is discarded and returns None.
        """
        files = directories = others = allocated = apparent = 0
        truncated: str | None = None
        pending = [self.backing]
        entries = 0
        deadline = None if budget is None else clock() + budget

        def interrupted() -> str | None:
            if stop is not None and stop.is_set():
                return "stopped"
            if deadline is not None and clock() >= deadline:
                return "time"
            return None

        while pending and truncated is None:
            truncated = interrupted()
            if truncated is not None:
                break
            current = pending.pop()
            try:
                iterator = _scandir(current)
            except OSError:
                others += 1
                continue
            with iterator:
                for entry in iterator:
                    entries += 1
                    if entries > MAX_FOOTPRINT_ENTRIES:
                        truncated = "entries"
                        break
                    if entries % 256 == 0 and (truncated := interrupted()):
                        break
                    try:
                        status = entry.stat(follow_symlinks=False)
                    except OSError:
                        others += 1
                        continue
                    allocated += getattr(status, "st_blocks", 0) * 512
                    if stat.S_ISDIR(status.st_mode):
                        directories += 1
                        pending.append(Path(entry.path))
                    elif stat.S_ISREG(status.st_mode):
                        files += 1
                        apparent += status.st_size
                    else:
                        others += 1
        if truncated == "stopped":
            return None
        footprint: dict[str, object] = {
            "apparent_bytes": apparent,
            "allocated_bytes": allocated,
            "files": files,
            "directories": directories,
            "other_entries": others,
            "truncated": truncated is not None,
            "truncated_by": truncated,
            "device": self.device,
        }
        with self._lock:
            self.footprint = footprint
            self.samples += 1
            # Any pass, complete or bounded, is a lower bound on the true peak.
            if not self.peak or allocated > self.peak["allocated_bytes"]:
                self.peak = dict(footprint)
        return footprint

    def release(self) -> None:
        """Remove the empty alias mountpoint; the namespace bind died with it."""
        if self.alias is None or self.released:
            self.released = True
            return
        try:
            os.rmdir(self.alias)
        except FileNotFoundError:
            pass
        except OSError as exc:
            # Something wrote into the host-side alias outside the namespace.
            # Never delete it recursively: report it and keep it for diagnosis.
            raise NativeCargoCustodyError(
                "native-cargo-custody.alias-not-empty: "
                + str(self.alias)
                + " ("
                + type(exc).__name__
                + ")"
            ) from exc
        self.released = True


@contextmanager
def native_cargo_custody_scope(
    parent: Path,
    *,
    environment: Mapping[str, str],
    policy: NativeCargoCustodyPolicy | None = None,
) -> Iterator[NativeCargoCustody]:
    """Custody for one real-native Cargo subprocess outside the test runner.

    Used by installed journeys. The backing directory is a fresh child of
    ``parent`` and is retained (it is the journey's evidence tree); only the
    alias mountpoint is released. Paths handed to the subprocess must be built
    from ``visible_scratch``. The custody record (alias to backing mapping,
    device, cleanup state and sampled footprint) is written beside the backing
    as ``<backing>.native-cargo-custody.json`` before the journey starts and
    again after teardown, on success and on the primary-failure path alike.
    """
    backing = Path(tempfile.mkdtemp(prefix="litai-pt-", dir=parent))
    try:
        custody = prepare_native_cargo_custody(
            backing, environment=environment, policy=policy
        )
    except BaseException:
        # Nothing ran: the empty backing is not evidence.
        try:
            os.rmdir(backing)
        except OSError:
            pass
        raise
    record = backing.parent / (backing.name + "." + RECORD_NAME)
    try:
        (backing / "tmp").mkdir()
        custody.write_record_file(record)
        custody.start_sampler()
        yield custody
    except BaseException:
        _finish_scope(custody, record, strict=False)
        raise
    _finish_scope(custody, record, strict=True)


def _finish_scope(custody: NativeCargoCustody, record: Path, *, strict: bool) -> None:
    """Attempt every teardown step; only raise when no primary failure exists."""
    errors: list[BaseException] = []
    for step in (
        lambda: custody.stop_sampler(timeout=SAMPLER_JOIN_SECONDS),
        custody.release,
        lambda: custody.write_record_file(record),
    ):
        try:
            step()
        except BaseException as exc:  # noqa: BLE001 - every step is attempted
            errors.append(exc)
    if strict and errors:
        raise errors[0]


def _bwrap_command(
    bwrap: str, backing: Path, alias: Path, cwd: Path, argv: Sequence[str]
) -> list[str]:
    # No pid/net/session unsharing: the runner's process-group ownership, its
    # deadlines and its killpg still reach bwrap and every descendant.
    return [
        bwrap,
        "--die-with-parent",
        "--dev-bind",
        "/",
        "/",
        "--bind",
        str(backing),
        str(alias),
        "--chdir",
        str(cwd),
        "--",
        *argv,
    ]


def _require_private_alias(alias: Path, parent: Path) -> None:
    status = alias.lstat()
    if (
        not stat.S_ISDIR(status.st_mode)
        or stat.S_IMODE(status.st_mode) & 0o077
        or alias.parent != parent
        or any(alias.iterdir())
    ):
        raise NativeCargoCustodyError(
            "native-cargo-custody.alias-not-private: " + str(alias)
        )


def prepare_native_cargo_custody(
    backing: Path,
    *,
    environment: Mapping[str, str],
    policy: NativeCargoCustodyPolicy | None = None,
) -> NativeCargoCustody:
    """Decide and establish custody for one opted-in worker scratch."""
    selected = policy or NativeCargoCustodyPolicy()
    backing = backing.resolve(strict=True)
    device = backing.stat().st_dev
    ambient = cargo_configuration_ancestors(backing)
    if not ambient:
        return NativeCargoCustody("direct", backing, device, ())
    names = ", ".join(str(path) for path in ambient)
    if not selected.platform.startswith("linux"):
        raise NativeCargoCustodyError(
            "native-cargo-custody.namespace-unavailable: ambient Cargo "
            "configuration " + names + " is an ancestor of the worker scratch and "
            "this platform has no private mount namespace; run from a TMPDIR "
            "outside any tree with .cargo/config(.toml)"
        )
    bwrap = (selected.resolve_tool or shutil.which)("bwrap")
    if not bwrap:
        raise NativeCargoCustodyError(
            "native-cargo-custody.namespace-unavailable: ambient Cargo "
            "configuration " + names + " is an ancestor of the worker scratch and "
            "bwrap was not found; install bubblewrap or run from a TMPDIR outside "
            "any tree with .cargo/config(.toml). The guard is not weakened."
        )
    parent = selected.selected_alias_parent(environment)
    try:
        parent = parent.resolve(strict=True)
    except OSError as exc:
        raise NativeCargoCustodyError(
            "native-cargo-custody.alias-parent-missing: " + str(parent)
        ) from exc
    if not parent.is_dir():
        raise NativeCargoCustodyError(
            "native-cargo-custody.alias-parent-missing: " + str(parent)
        )
    hostile = cargo_configuration_ancestors(parent)
    if hostile:
        raise NativeCargoCustodyError(
            "native-cargo-custody.alias-parent-ambient: "
            + str(parent)
            + " has ambient Cargo configuration "
            + ", ".join(str(path) for path in hostile)
        )
    # Name the alias after its backing scratch so retained paths map visibly.
    alias = parent / (ALIAS_PREFIX + backing.name.removeprefix("litai-pt-"))
    try:
        os.mkdir(alias, 0o700)
    except OSError as exc:
        raise NativeCargoCustodyError(
            "native-cargo-custody.alias-unavailable: " + str(alias)
        ) from exc
    custody = NativeCargoCustody("namespace", backing, device, ambient, alias, bwrap)
    try:
        _require_private_alias(alias, parent)
        # Re-check the actual alias: configuration may appear between checks.
        if cargo_configuration_ancestors(alias):
            raise NativeCargoCustodyError(
                "native-cargo-custody.alias-parent-ambient: " + str(alias)
            )
        try:
            probe = subprocess.run(
                _bwrap_command(
                    bwrap,
                    backing,
                    alias,
                    alias,
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        "-c",
                        "import os,sys; s=os.stat(sys.argv[1]); "
                        "sys.exit(0 if s.st_dev == int(sys.argv[2]) else 3)",
                        str(alias),
                        str(device),
                    ],
                ),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=PROBE_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise NativeCargoCustodyError(
                "native-cargo-custody.namespace-unavailable: bwrap probe failed ("
                + type(exc).__name__
                + ")"
            ) from exc
        if probe.returncode:
            raise NativeCargoCustodyError(
                "native-cargo-custody.namespace-unavailable: bwrap could not bind "
                "the worker scratch privately (exit "
                + str(probe.returncode)
                + "): "
                + probe.stderr.decode(errors="replace")[-1024:].strip()
            )
    except BaseException:
        custody.release()
        raise
    return custody

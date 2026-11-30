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
from collections.abc import Callable, Mapping, Sequence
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
_CONFIGURATION_NAMES = ("config", "config.toml")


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
    last_sample: float = 0.0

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
        return {
            "schema": RECORD_SCHEMA,
            "mode": self.mode,
            "backing": str(self.backing),
            "alias": None if self.alias is None else str(self.alias),
            "device": self.device,
            "ambient_configuration": [str(path) for path in self.ambient],
            "alias_released": self.released,
            "footprint": dict(self.footprint),
            "peak_footprint": dict(self.peak),
            "footprint_samples": self.samples,
        }

    def write_record(self, directory: Path) -> None:
        (directory / RECORD_NAME).write_text(
            json.dumps(self.describe(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    def sample(self, now: float, *, interval: float = SAMPLE_INTERVAL_SECONDS) -> None:
        """Periodically fold a census into the module's observed peak."""
        if self.samples and now - self.last_sample < interval:
            return
        self.last_sample = now
        self.measure()

    def measure(self) -> dict[str, object]:
        """Bounded, non-following census of the backing scratch."""
        files = directories = others = allocated = apparent = 0
        truncated = False
        pending = [self.backing]
        entries = 0
        while pending:
            current = pending.pop()
            try:
                iterator = os.scandir(current)
            except OSError:
                others += 1
                continue
            with iterator:
                for entry in iterator:
                    entries += 1
                    if entries > MAX_FOOTPRINT_ENTRIES:
                        truncated = True
                        pending.clear()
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
        self.footprint = {
            "apparent_bytes": apparent,
            "allocated_bytes": allocated,
            "files": files,
            "directories": directories,
            "other_entries": others,
            "truncated": truncated,
            "device": self.device,
        }
        self.samples += 1
        if not self.peak or allocated > self.peak["allocated_bytes"]:
            self.peak = dict(self.footprint)
        return self.footprint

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

"""Bound Rebar3 discovery for admitted Hex Rebar3 deps, never implicit downloads."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from literate_ai._filesystem import path_is_link_or_reparse
from literate_ai.contracts import ContentIdentity, canonical_identity

from ._process import run_bounded_process
from .elixir import (
    DEFAULT_ELIXIR_VERSION_TIMEOUT_SECONDS,
    ElixirToolchain,
    _shebang_interpreters,
)
from .python import BuildError, executable_file_digest

REBAR3_TOOLCHAIN_SCHEMA = "literate-ai/rebar3-toolchain@1"
_REBAR3_VERSION_LINE = re.compile(
    r"^rebar\s+(3\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s+"
    r"on\s+Erlang/OTP\s+(\d+)\s+Erts\s+([0-9.]+)\s*$"
)
_MAX_REBAR3_BYTES = 64 * 1024 * 1024


def sanitized_rebar3_environment(
    environment: Mapping[str, str],
    *,
    cache_dir: Path,
    config_dir: Path,
    home_dir: Path | None = None,
) -> dict[str, str]:
    """Strip ambient Mix/Hex/Rebar/Erlang overrides and pin offline task-local state."""
    cleaned = {
        name: value
        for name, value in environment.items()
        if not name.upper().startswith(("MIX_", "HEX_", "REBAR_"))
        and name.upper()
        not in {"ERL_LIBS", "ERL_FLAGS", "ERL_AFLAGS", "ELIXIR_ERL_OPTIONS"}
    }
    cleaned["REBAR_CACHE_DIR"] = str(cache_dir)
    cleaned["REBAR_GLOBAL_CONFIG_DIR"] = str(config_dir)
    cleaned["REBAR_OFFLINE"] = "1"
    cleaned["HEX_OFFLINE"] = "1"
    if home_dir is not None:
        cleaned["HOME"] = str(home_dir)
    return cleaned


def _selected_escript(
    elixir: ElixirToolchain, environment: Mapping[str, str], executable: Path
) -> Path:
    """Resolve the escript companion bound to the selected Erlang/OTP installation."""
    vm_path = Path(elixir.native_dependency_commands[0][0]).resolve(strict=True)
    erts_bin = vm_path.parent
    otp_bin = erts_bin.parent.parent / "bin"
    candidates = ("escript.exe", "escript") if os.name == "nt" else ("escript",)
    for directory in (erts_bin, otp_bin):
        for name in candidates:
            candidate = directory / name
            if candidate.is_file() and not path_is_link_or_reparse(candidate):
                return candidate.resolve(strict=True)
    for interpreter in _shebang_interpreters(executable, environment):
        if interpreter.name.lower() in {"escript", "escript.exe"}:
            resolved = interpreter.resolve(strict=True)
            if resolved.is_relative_to(erts_bin.parent.parent):
                return resolved
    raise ValueError(
        "escript companion is absent from the selected Erlang/OTP installation"
    )


def _observe(
    elixir: ElixirToolchain,
    executable: Path,
    environment: Mapping[str, str],
    *,
    timeout_seconds: float,
) -> tuple[str, str, tuple[tuple[str, str], ...]]:
    elixir.require_unchanged(environment)
    try:
        if path_is_link_or_reparse(executable) or not executable.is_file():
            raise ValueError("Rebar3 requires a regular executable file")
        resolved_exec = executable.resolve(strict=True)
        if resolved_exec.stat().st_size > _MAX_REBAR3_BYTES:
            raise ValueError("Rebar3 executable exceeds its bounded size limit")
        escript = _selected_escript(elixir, environment, resolved_exec)
        shebang_paths = (
            ()
            if os.name == "nt" and resolved_exec.suffix.lower() in {".bat", ".cmd"}
            else _shebang_interpreters(resolved_exec, environment)
        )
        for interpreter in shebang_paths:
            if interpreter.name == "env":
                continue
            resolved_interp = interpreter.resolve(strict=True)
            if resolved_interp != escript:
                raise ValueError(
                    "Rebar3 shebang resolves an interpreter outside selected escript"
                )
        before_exec = executable_file_digest(resolved_exec)
        before_escript = executable_file_digest(escript)
        with tempfile.TemporaryDirectory(prefix="rebar3-probe-") as temp_dir:
            temp_root = Path(temp_dir).resolve()
            probe_env = sanitized_rebar3_environment(
                environment,
                cache_dir=temp_root / "cache",
                config_dir=temp_root / "config",
                home_dir=temp_root / "home",
            )
            result = run_bounded_process(
                (str(escript), str(resolved_exec), "version"),
                cwd=temp_root,
                environment=probe_env,
                timeout_seconds=timeout_seconds,
                stdout_limit_bytes=256 * 1024,
                stderr_limit_bytes=256 * 1024,
                error_prefix="builder.rebar3_version",
            )
        if result.returncode:
            raise ValueError("Rebar3 version probe failed")
        lines = [
            line.strip()
            for line in result.stdout.decode("utf-8").splitlines()
            if line.strip()
        ]
        if len(lines) != 1:
            raise ValueError("Rebar3 version probe returned unexpected output")
        match = _REBAR3_VERSION_LINE.fullmatch(lines[0])
        if match is None:
            raise ValueError("Rebar3 version output does not match rebar 3.x")
        version, otp_version, _erts_version = match.groups()
        if otp_version != elixir.otp_version:
            raise ValueError(
                "Rebar3 ran on a different Erlang/OTP release than the selected Elixir"
            )
        after_exec = executable_file_digest(resolved_exec)
        after_escript = executable_file_digest(escript)
        if after_exec != before_exec or after_escript != before_escript:
            raise ValueError("Rebar3 or escript changed during observation")
        bindings = (
            (str(resolved_exec), before_exec),
            (str(escript), before_escript),
        )
    except (ValueError, TypeError, OSError, UnicodeDecodeError) as exc:
        raise BuildError(
            "builder.rebar3_toolchain_unavailable",
            "Rebar3 requires a verified rebar 3.x executable bound to the "
            "selected Erlang/OTP installation's escript runtime",
        ) from exc
    finally:
        elixir.require_unchanged(environment)
    return version, str(escript), bindings


@dataclass(frozen=True, slots=True)
class Rebar3Toolchain:
    """Observed Rebar3 executable and OTP escript companion; never downloads."""

    elixir: ElixirToolchain
    executable: str
    escript: str
    version: str
    file_bindings: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.elixir, ElixirToolchain)
            or not isinstance(self.executable, str)
            or not Path(self.executable).is_absolute()
            or not isinstance(self.escript, str)
            or not Path(self.escript).is_absolute()
            or not isinstance(self.version, str)
            or not re.fullmatch(
                r"3\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?",
                self.version,
            )
            or not isinstance(self.file_bindings, tuple)
            or len(self.file_bindings) != 2
            or self.file_bindings[0][0] != self.executable
            or self.file_bindings[1][0] != self.escript
            or len({path for path, _ in self.file_bindings}) != 2
        ):
            raise ValueError("Rebar3 requires exact executable and escript bindings")
        for _, digest in self.file_bindings:
            ContentIdentity.parse_uri(digest)

    @property
    def command(self) -> tuple[str, ...]:
        return (self.escript, self.executable)

    @property
    def identity(self) -> str:
        return canonical_identity(self.to_dict()).uri

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": REBAR3_TOOLCHAIN_SCHEMA,
            "elixir_toolchain_identity": self.elixir.identity,
            "executable": self.executable,
            "escript": self.escript,
            "version": self.version,
            "file_bindings": [list(item) for item in self.file_bindings],
        }

    def require_unchanged(self, environment: Mapping[str, str] | None = None) -> None:
        configured = dict(os.environ if environment is None else environment)
        try:
            observed = _observe(
                self.elixir,
                Path(self.executable),
                configured,
                timeout_seconds=DEFAULT_ELIXIR_VERSION_TIMEOUT_SECONDS,
            )
        except BuildError as exc:
            raise BuildError(
                "builder.rebar3_toolchain_changed",
                "Rebar3 or its selected Erlang/OTP escript became unavailable",
            ) from exc
        if observed != (self.version, self.escript, self.file_bindings):
            raise BuildError(
                "builder.rebar3_toolchain_changed",
                "Rebar3 executable or escript changed after selection",
            )


def discover_rebar3_toolchain(
    elixir: ElixirToolchain,
    environment: Mapping[str, str] | None = None,
    *,
    pinned_command: str | Sequence[str] | None = None,
    timeout_seconds: float = DEFAULT_ELIXIR_VERSION_TIMEOUT_SECONDS,
) -> Rebar3Toolchain:
    """Honor exact typed or REBAR3 pins; never download or fall back on bad pins."""
    if not isinstance(elixir, ElixirToolchain):
        raise TypeError("Rebar3 discovery requires an observed ElixirToolchain")
    if timeout_seconds <= 0:
        raise ValueError("Rebar3 probe timeout must be positive")
    configured = dict(os.environ if environment is None else environment)
    raw = (
        pinned_command
        if pinned_command is not None
        else configured.get("REBAR3", "rebar3")
    )
    try:
        command = (
            tuple(shlex.split(raw, posix=os.name != "nt"))
            if isinstance(raw, str)
            else tuple(raw)
        )
    except ValueError as exc:
        raise BuildError(
            "builder.rebar3_toolchain_unavailable", "invalid Rebar3 command"
        ) from exc
    if len(command) != 1 or not isinstance(command[0], str) or not command[0]:
        raise BuildError(
            "builder.rebar3_toolchain_unavailable",
            "Rebar3 pin must name one executable path",
        )
    candidate = Path(command[0])
    if candidate.is_absolute():
        executable = candidate
    else:
        found = shutil.which(command[0], path=configured.get("PATH"))
        if found is None:
            raise BuildError(
                "builder.rebar3_toolchain_unavailable",
                "Rebar3 executable was not found on PATH; provision it explicitly",
            )
        executable = Path(os.path.abspath(found))
    version, escript, bindings = _observe(
        elixir, executable, configured, timeout_seconds=timeout_seconds
    )
    toolchain = Rebar3Toolchain(
        elixir=elixir,
        executable=bindings[0][0],
        escript=escript,
        version=version,
        file_bindings=bindings,
    )
    toolchain.require_unchanged(configured)
    return toolchain

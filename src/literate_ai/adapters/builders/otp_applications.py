"""OTP application dependency custody bound to the selected Erlang/OTP installation."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from literate_ai._filesystem import path_is_link_or_reparse, require_safe_directory
from literate_ai.contracts import ContentIdentity, canonical_identity

from ._process import run_bounded_process
from .elixir import DEFAULT_ELIXIR_VERSION_TIMEOUT_SECONDS, ElixirToolchain
from .python import BuildError, canonical_tree_digest

OTP_APPLICATION_CLOSURE_SCHEMA = "literate-ai/otp-application-closure@1"
_OTP_APP_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_OTP_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}\Z")
_MAX_CLOSURE_APPS = 128
_MAX_OTP_FILES = 4096
_MAX_OTP_BYTES = 128 * 1024 * 1024

_OTP_PROBE = """declared = JSON.decode!(File.read!(hd(System.argv())))
root = Path.expand(List.to_string(:code.root_dir()))
resolve_app = fn app_name ->
  app = String.to_atom(app_name)
  case :code.lib_dir(app) do
    {:error, _} -> raise("unknown OTP application: " <> app_name)
    dir ->
      case Application.load(app) do
        :ok -> :ok
        {:error, {:already_loaded, ^app}} -> :ok
        other -> raise("failed to load OTP application: " <> inspect(other))
      end
      vsn = List.to_string(Application.spec(app, :vsn) || raise("missing vsn"))
      deps = Enum.map(Application.spec(app, :applications) || [], &Atom.to_string/1)
      modules = Application.spec(app, :modules) || []
      module_origins = Enum.map(modules, fn mod ->
        case :code.which(mod) do
          path when is_list(path) ->
            %{module: Atom.to_string(mod), path: Path.expand(List.to_string(path))}
          :preloaded ->
            %{module: Atom.to_string(mod), path: "preloaded"}
          other ->
            raise("missing OTP module origin: " <> inspect({mod, other}))
        end
      end)
      %{
        name: app_name,
        version: vsn,
        root: Path.expand(List.to_string(dir)),
        applications: Enum.sort(Enum.uniq(deps)),
        modules: module_origins
      }
  end
end
walk = fn walk, queue, acc ->
  case queue do
    [] -> acc
    [name | rest] ->
      if Map.has_key?(acc, name) do
        walk.(walk, rest, acc)
      else
        info = resolve_app.(name)
        walk.(walk, rest ++ info.applications, Map.put(acc, name, info))
      end
  end
end
closure = walk.(walk, declared, %{})
IO.puts(JSON.encode!(%{
  otp_version: System.otp_release(),
  root_dir: root,
  applications: closure |> Map.values() |> Enum.sort_by(& &1.name)
}))
"""


def _check_regular_tree_bounds(directory: Path) -> None:
    require_safe_directory(directory)
    file_count = 0
    total_bytes = 0
    for path in sorted(directory.rglob("*")):
        if path_is_link_or_reparse(path):
            raise ValueError("OTP application tree contains a symlink or reparse point")
        if path.is_dir():
            continue
        if not path.is_file():
            raise ValueError("OTP application tree contains a special file")
        file_count += 1
        total_bytes += path.stat().st_size
        if file_count > _MAX_OTP_FILES or total_bytes > _MAX_OTP_BYTES:
            raise ValueError("OTP application tree exceeds finite traversal budget")


@dataclass(frozen=True, slots=True)
class OtpApplicationEvidence:
    """Measured physical custody of one OTP application in the selected OTP root."""

    name: str
    version: str
    otp_relative_root: str
    ebin_tree_digest: str
    include_tree_digest: str | None
    priv_tree_digest: str | None
    applications: tuple[str, ...]
    module_count: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.name, str)
            or _OTP_APP_NAME.fullmatch(self.name) is None
            or not isinstance(self.version, str)
            or _OTP_VERSION.fullmatch(self.version) is None
            or not isinstance(self.otp_relative_root, str)
            or not self.otp_relative_root
            or self.otp_relative_root.startswith("/")
            or ".." in self.otp_relative_root.split("/")
            or not isinstance(self.applications, tuple)
            or any(
                not isinstance(dep, str) or _OTP_APP_NAME.fullmatch(dep) is None
                for dep in self.applications
            )
            or list(self.applications) != sorted(set(self.applications))
            or type(self.module_count) is not int
            or self.module_count < 0
        ):
            raise ValueError("Invalid OTP application evidence record")
        ContentIdentity.parse_uri(self.ebin_tree_digest)
        if self.include_tree_digest is not None:
            ContentIdentity.parse_uri(self.include_tree_digest)
        if self.priv_tree_digest is not None:
            ContentIdentity.parse_uri(self.priv_tree_digest)

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "version": self.version,
            "otp_relative_root": self.otp_relative_root,
            "ebin_tree_digest": self.ebin_tree_digest,
            "include_tree_digest": self.include_tree_digest,
            "priv_tree_digest": self.priv_tree_digest,
            "applications": list(self.applications),
            "module_count": self.module_count,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> OtpApplicationEvidence:
        if not isinstance(value, Mapping) or set(value) != {
            "name",
            "version",
            "otp_relative_root",
            "ebin_tree_digest",
            "include_tree_digest",
            "priv_tree_digest",
            "applications",
            "module_count",
        }:
            raise ValueError("OTP application evidence has an invalid shape")
        apps = value["applications"]
        if not isinstance(apps, list):
            raise ValueError("OTP application dependencies must be a list")
        return cls(
            name=value["name"],  # type: ignore[arg-type]
            version=value["version"],  # type: ignore[arg-type]
            otp_relative_root=value["otp_relative_root"],  # type: ignore[arg-type]
            ebin_tree_digest=value["ebin_tree_digest"],  # type: ignore[arg-type]
            include_tree_digest=value["include_tree_digest"],  # type: ignore[arg-type]
            priv_tree_digest=value["priv_tree_digest"],  # type: ignore[arg-type]
            applications=tuple(apps),  # type: ignore[arg-type]
            module_count=value["module_count"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class OtpApplicationClosure:
    """Complete verified transitive OTP closure for declared extra_applications."""

    declared: tuple[str, ...]
    otp_version: str
    elixir_toolchain_identity: str
    applications: tuple[OtpApplicationEvidence, ...]

    def __post_init__(self) -> None:
        if (
            not isinstance(self.declared, tuple)
            or not 1 <= len(self.declared) <= _MAX_CLOSURE_APPS
            or any(
                not isinstance(name, str) or _OTP_APP_NAME.fullmatch(name) is None
                for name in self.declared
            )
            or len(set(self.declared)) != len(self.declared)
            or not isinstance(self.otp_version, str)
            or not self.otp_version.isdigit()
            or not isinstance(self.applications, tuple)
            or not 1 <= len(self.applications) <= _MAX_CLOSURE_APPS
            or any(
                not isinstance(item, OtpApplicationEvidence)
                for item in self.applications
            )
        ):
            raise ValueError("Invalid OTP application closure")
        ContentIdentity.parse_uri(self.elixir_toolchain_identity)
        names = [item.name for item in self.applications]
        if names != sorted(set(names)):
            raise ValueError("OTP application closure must be sorted and unique")
        name_set = set(names)
        if not set(self.declared) <= name_set:
            raise ValueError("OTP application closure omits a declared application")
        for item in self.applications:
            if not set(item.applications) <= name_set:
                raise ValueError(
                    "OTP application closure omits a transitive OTP dependency"
                )

    @property
    def identity(self) -> str:
        return canonical_identity(self.to_dict()).uri

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": OTP_APPLICATION_CLOSURE_SCHEMA,
            "declared": list(self.declared),
            "otp_version": self.otp_version,
            "elixir_toolchain_identity": self.elixir_toolchain_identity,
            "applications": [item.to_dict() for item in self.applications],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> OtpApplicationClosure:
        if (
            not isinstance(value, Mapping)
            or set(value)
            != {
                "schema",
                "declared",
                "otp_version",
                "elixir_toolchain_identity",
                "applications",
            }
            or value["schema"] != OTP_APPLICATION_CLOSURE_SCHEMA
            or not isinstance(value["declared"], list)
            or not isinstance(value["applications"], list)
        ):
            raise ValueError("OTP application closure has an invalid shape")
        return cls(
            declared=tuple(value["declared"]),  # type: ignore[arg-type]
            otp_version=value["otp_version"],  # type: ignore[arg-type]
            elixir_toolchain_identity=value["elixir_toolchain_identity"],  # type: ignore[arg-type]
            applications=tuple(
                OtpApplicationEvidence.from_dict(item) for item in value["applications"]
            ),
        )


def _measure_otp_app(
    otp_root: Path, raw_entry: Mapping[str, object], *, forbidden_names: frozenset[str]
) -> tuple[OtpApplicationEvidence, Path]:
    if not isinstance(raw_entry, Mapping) or set(raw_entry) != {
        "name",
        "version",
        "root",
        "applications",
        "modules",
    }:
        raise ValueError("OTP probe returned an invalid application record")
    name = raw_entry["name"]
    version = raw_entry["version"]
    root_text = raw_entry["root"]
    deps = raw_entry["applications"]
    modules = raw_entry["modules"]
    if (
        not isinstance(name, str)
        or _OTP_APP_NAME.fullmatch(name) is None
        or name in forbidden_names
        or not isinstance(version, str)
        or not isinstance(root_text, str)
        or not isinstance(deps, list)
        or not isinstance(modules, list)
    ):
        raise ValueError("OTP application name collides or has invalid metadata")
    app_root = Path(root_text).resolve(strict=True)
    if not app_root.is_relative_to(otp_root) or app_root == otp_root:
        raise ValueError(
            "OTP application resolved outside the selected Erlang/OTP installation"
        )
    relative_root = app_root.relative_to(otp_root).as_posix()
    ebin = app_root / "ebin"
    if not ebin.is_dir() or path_is_link_or_reparse(ebin):
        raise ValueError("OTP application lacks a regular ebin directory")
    if not (ebin / f"{name}.app").is_file() or path_is_link_or_reparse(
        ebin / f"{name}.app"
    ):
        raise ValueError("OTP application lacks its regular .app descriptor")
    _check_regular_tree_bounds(ebin)
    ebin_digest = canonical_tree_digest(ebin)
    for mod in modules:
        if (
            not isinstance(mod, Mapping)
            or set(mod) != {"module", "path"}
            or not isinstance(mod["module"], str)
            or not isinstance(mod["path"], str)
        ):
            raise ValueError("OTP module origin record is invalid")
        if mod["path"] == "preloaded":
            continue
        mod_path = Path(mod["path"]).resolve(strict=True)
        if not mod_path.is_relative_to(ebin):
            raise ValueError(
                "OTP module origin escaped its selected OTP application ebin"
            )
    include_dir = app_root / "include"
    include_digest: str | None = None
    if include_dir.exists():
        if not include_dir.is_dir() or path_is_link_or_reparse(include_dir):
            raise ValueError("OTP application include path is not a regular directory")
        _check_regular_tree_bounds(include_dir)
        include_digest = canonical_tree_digest(include_dir)
    priv_dir = app_root / "priv"
    priv_digest: str | None = None
    if priv_dir.exists():
        if not priv_dir.is_dir() or path_is_link_or_reparse(priv_dir):
            raise ValueError("OTP application priv path is not a regular directory")
        _check_regular_tree_bounds(priv_dir)
        priv_digest = canonical_tree_digest(priv_dir)
    evidence = OtpApplicationEvidence(
        name=name,
        version=version,
        otp_relative_root=relative_root,
        ebin_tree_digest=ebin_digest,
        include_tree_digest=include_digest,
        priv_tree_digest=priv_digest,
        applications=tuple(sorted(set(deps))),
        module_count=len(modules),
    )
    return evidence, app_root


def observe_otp_application_closure(
    elixir: ElixirToolchain,
    declared: tuple[str, ...],
    *,
    environment: Mapping[str, str],
    probe_input_path: Path,
    forbidden_names: frozenset[str] = frozenset(),
    timeout_seconds: float = DEFAULT_ELIXIR_VERSION_TIMEOUT_SECONDS,
) -> tuple[OtpApplicationClosure, tuple[tuple[str, Path], ...], bytes, bytes]:
    """Resolve and physically measure declared OTP applications and their closure."""
    if not isinstance(elixir, ElixirToolchain):
        raise TypeError("OTP observation requires an observed ElixirToolchain")
    if (
        not isinstance(declared, tuple)
        or not 1 <= len(declared) <= _MAX_CLOSURE_APPS
        or len(set(declared)) != len(declared)
    ):
        raise ValueError("OTP observation requires distinct declared application names")
    if set(declared) & forbidden_names:
        raise BuildError(
            "builder.mix_otp_application_collision",
            "Declared OTP application collides with the project app or a Hex dep",
        )
    elixir.require_unchanged(environment)
    probe_input_path.write_text(json.dumps(list(declared)), encoding="utf-8")
    result = run_bounded_process(
        (*elixir.command, "-e", _OTP_PROBE, "--", str(probe_input_path)),
        cwd=probe_input_path.parent,
        environment=environment,
        timeout_seconds=timeout_seconds,
        stdout_limit_bytes=4 * 1024 * 1024,
        stderr_limit_bytes=1 * 1024 * 1024,
        error_prefix="builder.mix_otp",
    )
    elixir.require_unchanged(environment)
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace")
        raise BuildError(
            "builder.mix_otp_application_invalid",
            f"OTP application resolution failed: {detail}",
        )
    try:
        payload = json.loads(result.stdout)
        if (
            not isinstance(payload, dict)
            or set(payload) != {"otp_version", "root_dir", "applications"}
            or payload["otp_version"] != elixir.otp_version
            or not isinstance(payload["root_dir"], str)
            or not isinstance(payload["applications"], list)
            or not 1 <= len(payload["applications"]) <= _MAX_CLOSURE_APPS
        ):
            raise ValueError("OTP application probe returned an invalid envelope")
        otp_root = Path(payload["root_dir"]).resolve(strict=True)
        vm_path = Path(elixir.native_dependency_commands[0][0]).resolve(strict=True)
        if not vm_path.is_relative_to(otp_root):
            raise ValueError(
                "OTP root directory disagrees with the selected BEAM emulator"
            )
        evidences: list[OtpApplicationEvidence] = []
        roots: list[tuple[str, Path]] = []
        for entry in payload["applications"]:
            evidence, app_root = _measure_otp_app(
                otp_root, entry, forbidden_names=forbidden_names
            )
            evidences.append(evidence)
            roots.append((evidence.name, app_root))
        evidences.sort(key=lambda item: item.name)
        roots.sort(key=lambda item: item[0])
        closure = OtpApplicationClosure(
            declared=declared,
            otp_version=elixir.otp_version,
            elixir_toolchain_identity=elixir.identity,
            applications=tuple(evidences),
        )
    except (ValueError, TypeError, KeyError, OSError, UnicodeDecodeError) as exc:
        raise BuildError(
            "builder.mix_otp_application_invalid",
            f"OTP application custody verification failed: {exc}",
        ) from exc
    return closure, tuple(roots), result.stdout, result.stderr


def require_otp_application_closure_unchanged(
    closure: OtpApplicationClosure,
    physical_roots: tuple[tuple[str, Path], ...],
) -> None:
    """Re-verify ebin/include/priv digests for every observed OTP application."""
    if not isinstance(closure, OtpApplicationClosure):
        raise TypeError("Requires a typed OtpApplicationClosure")
    root_map = dict(physical_roots)
    if set(root_map) != {item.name for item in closure.applications}:
        raise BuildError(
            "builder.mix_otp_application_changed",
            "OTP application root mapping differs from closure",
        )
    try:
        for item in closure.applications:
            app_root = root_map[item.name]
            ebin = app_root / "ebin"
            if canonical_tree_digest(ebin) != item.ebin_tree_digest:
                raise ValueError(f"OTP application {item.name} ebin changed")
            include_dir = app_root / "include"
            if item.include_tree_digest is None:
                if include_dir.exists():
                    raise ValueError(f"OTP application {item.name} gained include/")
            elif canonical_tree_digest(include_dir) != item.include_tree_digest:
                raise ValueError(f"OTP application {item.name} include/ changed")
            priv_dir = app_root / "priv"
            if item.priv_tree_digest is None:
                if priv_dir.exists():
                    raise ValueError(f"OTP application {item.name} gained priv/")
            elif canonical_tree_digest(priv_dir) != item.priv_tree_digest:
                raise ValueError(f"OTP application {item.name} priv/ changed")
    except (OSError, ValueError) as exc:
        raise BuildError(
            "builder.mix_otp_application_changed",
            f"Selected OTP application bytes changed during build: {exc}",
        ) from exc

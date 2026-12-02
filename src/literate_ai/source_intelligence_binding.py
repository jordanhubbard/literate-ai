"""Case A -> case C binding of the configured CodeGraph provider (ADR 0082 §1).

Case A, the configured command (``shutil.which(command)``, the npm shim), is
the IDENTITY SOURCE ONLY: the broker never executes it. Case C is the narrowed
terminal exec its bundle launcher performs, DERIVED from case A's resolution
and refused unless every shape is exactly the reviewed one
(``project.source_intelligence_provider_shape_unsupported``).

The binding identity replaces the shim digest in C2's plan-bound provider
identity. It covers the case A chain (recorded, never run), the launcher
text, the bundled ``node``, its ``PT_INTERP`` loader, the transitive
``DT_NEEDED`` closure of ``node`` and ``codegraph-kernel.node`` resolved
through the bound ``ld.so.cache``, the bundle's ``lib/`` tree,
``package.json`` and the argv prefix. Every bound file is later sealed from
its ACTUAL bytes and must read back to its bound digest
(``seal_binding``), so a host change after binding cannot reach the run.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import struct
from contextvars import ContextVar
from dataclasses import dataclass

from literate_ai.project_source_index import ProjectSourceIntelligenceError, read_finite
from literate_ai.source_intelligence_arch import PROFILES

SHAPE = "project.source_intelligence_provider_shape_unsupported"
# A KNOWN architecture profile whose CodeGraph bundle has no REVIEWED shape
# row yet (no reviewed shim/launcher bytes pinned for it): typed refusal
# before any discovery read. Never completion; an open release blocker.
PROFILE_UNREVIEWED = "project.source_intelligence_profile_unreviewed"
UNAVAILABLE = "project.source_intelligence_command_unavailable"
CHANGED = "project.source_intelligence_command_changed"
SHIM_SHEBANG = "#!/usr/bin/env node"
LAUNCHER_EXEC = (
    'exec "$DIR/node" --liftoff-only --disable-warning=ExperimentalWarning '
    '"$DIR/lib/dist/bin/codegraph.js" "$@"'
)
# Node's platform package per profile (the installed package's
# optionalDependencies name these; ``npm-shim.js`` dispatches to them).
PACKAGES = {
    "aarch64": "@colbymchenry/codegraph-linux-arm64",
    "x86_64": "@colbymchenry/codegraph-linux-x64",
}
# The published registry ``dist`` record of each reviewed non-local bundle.
# x86_64 1.6.2 PROVENANCE: the public registry metadata equals this anchor
# exactly; the actual tarball (64,299,092 B, sha256 42da3e08...068e) matches
# the sha512 integrity and the sha1 shasum and has 1321 members; its regular
# members were inspected IN MEMORY only (no extraction, install or execution)
# by Codex (codex-claude-review/c2-x86-bundle-review/review.json, sha256
# 286cd493...e724) and independently by the C2 implementer
# (c2-platform-logs/x64-own-inspection.json, x64-lib-tree.json). Those
# member digests are the REVIEWED_SHAPES x86_64 row below.
ACQUISITION_ANCHORS = {
    ("x86_64", "1.6.2"): {
        "package": "@colbymchenry/codegraph-linux-x64",
        "tarball": "https://registry.npmjs.org/@colbymchenry/codegraph-linu"
        "x-x64/-/codegraph-linux-x64-1.6.2.tgz",
        "integrity": "sha512-DJWizz1qHNr1MsbK6fz1mjVUQjeTH3T+L0D2BGaLkygWzB"
        "nNMG30MvLq1ae0m6cUV414U8aEow5Eb/kIORA8+w==",
        "shasum": "7fca3d49db06571846ca98bca778c4ee6e83553c",
        "file_count": 1321,
        "tarball_sha256": "42da3e0834ca2423dbba1e6625d9d7d5a6bdeb533d78dd9e"
        "b6196053f035068e",
        "review": "codex-claude-review/c2-x86-bundle-review/review.json",
        "review_sha256": "286cd49368b143859a44514b6618c2bf9a81e012ba920d80e"
        "3bd7a66e8aee724",
    },
}
# REVIEWED SHAPES (Codex counter codex-c2-binding-unreviewed-chain-counter):
# the WHOLE shim body and the WHOLE launcher text must be byte-identical to a
# reviewed release. The shim's dispatch (require.resolve(pkg + '/bin/codegraph'),
# argv passthrough, CODEGRAPH_HOST_PPID) and every launcher assignment and
# argument feeding the exec (SELF, the symlink loop, DIR, the exec line) are
# fixed by these digests; ANY changed line, assignment or argument refuses
# provider_shape_unsupported. A new CodeGraph release needs a reviewed row.
REVIEWED_SHAPES = {
    ("aarch64", "1.6.2"): {
        "installed_package": "@colbymchenry/codegraph",
        "platform_package_keys": (
            "cpu",
            "description",
            "files",
            "license",
            "name",
            "os",
            "repository",
            "version",
        ),
        "shim": "sha256:80419260f06862d7a422d13ef69e3b24c7a21dbef4309bce41d"
        "b02ad642b1877",
        "launcher": "sha256:3184bbf582b5db7cffd07373017631fdc4392842860c2e3"
        "991be3f23b6fb3559",
    },
    # REVIEWED from the published linux-x64 1.6.2 tarball (ACQUISITION_ANCHORS
    # provenance). The shim is the arch-independent installed package's (the
    # same reviewed body); the launcher is byte-identical to the aarch64 one.
    # The WHOLE bundle is pinned: platform package.json, node, the addon, the
    # PT_INTERP path and the lib/ tree digest (1318 files). Binding a profile
    # is NOT execution qualification: x86_64 stays unqualified (arch profile).
    ("x86_64", "1.6.2"): {
        "installed_package": "@colbymchenry/codegraph",
        "platform_package_keys": (
            "cpu",
            "description",
            "files",
            "license",
            "name",
            "os",
            "repository",
            "version",
        ),
        "shim": "sha256:80419260f06862d7a422d13ef69e3b24c7a21dbef4309bce41d"
        "b02ad642b1877",
        "launcher": "sha256:3184bbf582b5db7cffd07373017631fdc4392842860c2e3"
        "991be3f23b6fb3559",
        "platform_package": "sha256:15f267aea50e869e938439027234e77c1ec2a76"
        "abf2defc513d50430da65f857",
        "node": "sha256:b2959781cc5a74c357ffa02367efa8a0330cbb1c9cb347732fd"
        "faaaca381cbcd",
        "addon": "sha256:aba46b16478436f14fdfcb0351d2ac16474f88419439b482c6"
        "c8c177a51bd013",
        "interpreter": "/lib64/ld-linux-x86-64.so.2",
        "lib_tree": "sha256:f5c5b522ecc2a1001e3d8f885c93fa621dda3551a6fb825"
        "58bd9a341ffc3aeae",
    },
}
# Optional whole-bundle pins a reviewed row may carry (checked from the bound
# digests, no extra reads); a row without them is unchanged (aarch64).
BUNDLE_PINS = ("platform_package", "node", "addon", "interpreter", "lib_tree")


def lib_tree_digest(rows) -> str:
    """sha256 of the canonical sorted ``[relative, "sha256:..."]`` lib/ rows."""
    blob = json.dumps(
        sorted([list(row) for row in rows]), separators=(",", ":")
    ).encode()
    return "sha256:" + hashlib.sha256(blob).hexdigest()


LAUNCHER_ASSIGNMENTS = (
    'SELF="$0"',
    'DIR="$(cd "$(dirname "$SELF")/.." && pwd)"',
    'CODEGRAPH_HOST_PPID="${CODEGRAPH_HOST_PPID:-$PPID}"',
)
NODE_FLAGS = ("--liftoff-only", "--disable-warning=ExperimentalWarning")
BUNDLE = "/cg"
ENTRY = BUNDLE + "/lib/dist/bin/codegraph.js"
LD_CACHE = "/etc/ld.so.cache"  # the namespace key
LD_CACHE_HOST = LD_CACHE  # the host file read once (a test seam; same path)
CACHE_MAGIC = b"glibc-ld.so.cache1.1"
CACHE_AARCH64_FLAGS = PROFILES["aarch64"].ld_cache_flags  # 0x0A03
MAXIMUM_BUNDLE_FILES = 20_000
MAXIMUM_BUNDLE_BYTES = 1 << 30


def _shape(message: str):
    raise ProjectSourceIntelligenceError(SHAPE, message)


# The operation's ONE original deadline, scoped to the execution context of
# the derive call (never a process global: overlapping operations each keep
# their own budget; Codex source condition on the mutable _DEADLINE).
_DEADLINE: ContextVar = ContextVar("litai_c2_binding_deadline", default=None)


def _read(path: str, limit: int = MAXIMUM_BUNDLE_BYTES) -> bytes:
    """Every binding read is finite, non-blocking, no-follow and deadline
    bound (``read_finite``; Codex FIFO/deadline counter)."""
    return read_finite(path, limit=limit, code=CHANGED, deadline=_DEADLINE.get())


def _file_digest(path: str) -> tuple[str, int]:
    data = _read(path)
    return "sha256:" + hashlib.sha256(data).hexdigest(), len(data)


@dataclass(frozen=True)
class BoundFile:
    key: str  # namespace key
    host: str  # real host path, read once into a sealed copy
    digest: str
    size: int
    mode: int  # namespace mode (0o555 executable, 0o444 data)

    def row(self) -> list:
        return [self.key, self.digest, self.size, oct(self.mode)]


@dataclass(frozen=True)
class CaseCBinding:
    configured: str
    case_a: dict
    launcher_digest: str
    loader: BoundFile
    files: tuple[BoundFile, ...]
    version: str
    argv_prefix: tuple[str, ...]
    identity: str

    def key_roots(self) -> tuple[str, ...]:
        roots = {BUNDLE}
        for item in self.files:
            if not item.key.startswith(BUNDLE + "/") and item.key != LD_CACHE:
                roots.add(item.key.rsplit("/", 1)[0])
        return tuple(sorted(roots))


def _elf(path: str, machine: int | None = None) -> dict:
    """PT_INTERP, DT_NEEDED and RPATH/RUNPATH of a little-endian ELF64 whose
    ``e_machine`` is the profile's (a foreign-architecture image refuses)."""
    data = _read(path)
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        _shape(f"a bound provider image is not little-endian ELF64: {path}")
    (e_machine,) = struct.unpack_from("<H", data, 18)
    if machine is not None and e_machine != machine:
        _shape(
            "a bound provider image is not the profile's ELF machine "
            f"({e_machine}): {path}"
        )
    (program_offset,) = struct.unpack_from("<Q", data, 32)
    entry_size, count = struct.unpack_from("<HH", data, 54)
    headers = [
        struct.unpack_from("<IIQQQQQQ", data, program_offset + i * entry_size)
        for i in range(count)
    ]
    interpreter, dynamic, loads = None, None, []
    for kind, _flags, offset, address, _physical, size, _memory, _align in headers:
        if kind == 3:
            interpreter = data[offset : offset + size].rstrip(b"\0").decode()
        elif kind == 2:
            dynamic = (offset, size)
        elif kind == 1:
            loads.append((address, offset, size))

    def to_offset(address):
        for start, offset, size in loads:
            if start <= address < start + size:
                return address - start + offset
        _shape(f"a bound provider image has an unmapped string table: {path}")

    needed, search = [], []
    if dynamic is not None:
        entries = [
            struct.unpack_from("<qQ", data, dynamic[0] + i * 16)
            for i in range(dynamic[1] // 16)
        ]
        table = next((value for tag, value in entries if tag == 5), None)
        if table is not None:
            base = to_offset(table)

            def text(offset):
                end = data.index(b"\0", base + offset)
                return data[base + offset : end].decode()

            for tag, value in entries:
                if tag == 1:
                    needed.append(text(value))
                elif tag in (15, 29):
                    search.append(text(value))
    if search:
        _shape(f"a bound provider image declares an RPATH/RUNPATH: {path}")
    return {"interpreter": interpreter, "needed": needed}


def _ld_cache(
    path: str | None = None, flags: int = CACHE_AARCH64_FLAGS
) -> dict[str, str]:
    """soname -> first entry with the profile's ``flags`` (aarch64 0x0A03,
    x86_64 0x0303) of the new-format ``ld.so.cache``. Bounded: the entry
    table and every string must lie inside the file."""
    data = _read(path or LD_CACHE_HOST, 64 << 20)
    if not data.startswith(CACHE_MAGIC) or len(data) < 48:
        _shape("the host ld.so.cache is not the reviewed new format")
    (count,) = struct.unpack_from("<I", data, 20)
    if 48 + count * 24 > len(data):
        _shape("the host ld.so.cache entry table exceeds the file")
    resolved: dict[str, str] = {}

    def text(offset):
        end = data.find(b"\0", offset)
        if offset >= len(data) or end < 0:
            _shape("the host ld.so.cache has an out-of-bounds string")
        return data[offset:end].decode()

    for position in range(count):
        entry_flags, key, value, _os, _hwcap = struct.unpack_from(
            "<iIIIQ", data, 48 + position * 24
        )
        if entry_flags == flags:
            resolved.setdefault(text(key), text(value))
    return resolved


def _require_regular(path: str) -> None:
    try:
        status = os.lstat(path)
    except OSError:
        _shape(f"a bound provider file is not a regular file: {path}")
    if not stat.S_ISREG(status.st_mode):
        _shape(f"a bound provider file is not a regular file: {path}")


def derive_case_c(
    command: str,
    *,
    search_path: str | None = None,
    machine: str | None = None,
    deadline=None,
) -> CaseCBinding:
    """Resolve the configured command (case A) and derive case C, refusing
    any shape that is not exactly the reviewed one. Nothing is executed."""
    if deadline is not None:
        deadline.require("binding discovery")  # before ANY discovery read
    token = _DEADLINE.set(deadline)
    try:
        return _derive(command, search_path, machine)
    finally:
        _DEADLINE.reset(token)


def _derive(command, search_path, machine) -> CaseCBinding:
    import platform

    machine = machine or platform.machine()
    package = PACKAGES.get(machine)
    profile = PROFILES.get(machine)
    if package is None or profile is None:
        _shape(f"no reviewed CodeGraph bundle shape for {machine}")
    if not any(row_machine == machine for row_machine, _version in REVIEWED_SHAPES):
        # Implemented machinery, NO reviewed bytes: refuse before ANY read.
        raise ProjectSourceIntelligenceError(
            PROFILE_UNREVIEWED,
            f"the {machine} CodeGraph profile has no reviewed shim/launcher shape; "
            "reviewed bundle bytes must be pinned before it can bind (open blocker)",
        )
    configured = shutil.which(command, path=search_path)
    if configured is None:
        raise ProjectSourceIntelligenceError(
            UNAVAILABLE, "the configured CodeGraph command is unavailable or unusable"
        )
    shim = os.path.realpath(configured)
    first = _read(shim, 1 << 20).split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    if first != SHIM_SHEBANG:
        _shape("the configured command is not the reviewed CodeGraph npm shim")
    # The reviewed shim dispatches ``require.resolve(pkg + '/bin/codegraph')``
    # from its own directory (Codex counter
    # codex-c2-package-exports-binding-counter). Model Node's resolution:
    # the FIRST ``node_modules/<pkg>`` on the upward walk is the one Node
    # picks; the reviewed installed relationship requires it to be the
    # platform optionalDependency nested in the installed package itself.
    shim_package = os.path.dirname(shim)
    bundle = None
    directory = shim_package
    while True:
        if os.path.basename(directory) != "node_modules":
            candidate = os.path.join(directory, "node_modules", package)
            if os.path.lexists(candidate):
                bundle = candidate
                break
        if directory == "/":
            break
        directory = os.path.dirname(directory)
    if bundle is None:
        _shape("the configured command's platform bundle is not installed")
    if bundle != os.path.join(shim_package, "node_modules", package) or os.path.islink(
        bundle
    ):
        _shape(
            "the platform bundle Node resolves is not the installed package"
            "'s nested dependency"
        )
    launcher = os.path.realpath(os.path.join(bundle, "bin", "codegraph"))
    text = _read(launcher, 1 << 20).decode("utf-8", "replace")
    lines = text.splitlines()
    if lines[:1] != ["#!/bin/sh"] or [
        line for line in lines if line.startswith("exec ")
    ] != [LAUNCHER_EXEC]:
        _shape("the CodeGraph bundle launcher is not the reviewed exec shape")
    code = [
        line.strip()
        for line in lines[1:]
        if line.strip() and not line.strip().startswith("#")
    ]
    if (
        code[-1:] != [LAUNCHER_EXEC]
        or any(a not in code for a in LAUNCHER_ASSIGNMENTS)
        or sum(1 for line in code if line.startswith("DIR=")) != 1
    ):
        _shape("the CodeGraph bundle launcher assignments are not the reviewed shape")
    root = os.path.realpath(os.path.join(os.path.dirname(launcher), ".."))
    shape_version = json.loads(_read(os.path.join(root, "package.json"), 1 << 20)).get(
        "version"
    )
    shape = REVIEWED_SHAPES.get((machine, shape_version))
    if shape is None:
        _shape(f"no reviewed CodeGraph shape for {machine} {shape_version!r}")
    installed = json.loads(_read(os.path.join(shim_package, "package.json"), 1 << 20))
    platform_meta = json.loads(_read(os.path.join(bundle, "package.json"), 1 << 20))
    if (
        installed.get("name") != shape["installed_package"]
        or installed.get("version") != shape_version
        or installed.get("bin") != {"codegraph": "npm-shim.js"}
        or (installed.get("optionalDependencies") or {}).get(package) != shape_version
        or package == installed.get("name")
    ):
        _shape(
            "the installed CodeGraph package is not the reviewed dispatch relationship"
        )
    if (
        tuple(sorted(platform_meta)) != shape["platform_package_keys"]
        or platform_meta.get("name") != package
        or platform_meta.get("version") != shape_version
    ):
        # No "exports", "main", "imports", "browser" or "type": nothing may
        # redirect ``<pkg>/bin/codegraph`` away from the reviewed launcher.
        _shape(
            "the platform package metadata redirects or renames the reviewed resolution"
        )
    if _file_digest(shim)[0] != shape["shim"]:
        _shape("the configured command's shim body is not the reviewed dispatch shape")
    if _file_digest(launcher)[0] != shape["launcher"]:
        _shape("the CodeGraph bundle launcher text is not the reviewed shape")
    if root != os.path.realpath(bundle) or os.path.islink(
        os.path.join(bundle, "bin", "codegraph")
    ):
        _shape("the CodeGraph launcher is not the resolved bundle's own file")
    node = os.path.join(root, "node")
    addon = os.path.join(root, "lib", "kernel", "codegraph-kernel.node")
    for item in (node, addon, os.path.join(root, "package.json")):
        _require_regular(item)
    node_elf = _elf(node, profile.elf_machine)
    interpreter = node_elf["interpreter"]
    if not interpreter or not interpreter.startswith("/"):
        _shape("the bundled node has no absolute PT_INTERP loader")
    cache = _ld_cache(LD_CACHE_HOST, profile.ld_cache_flags)
    loader_real = os.path.realpath(interpreter)

    def closure(image: str) -> dict[str, str]:
        seen: dict[str, str] = {}
        queue = [image]
        while queue:
            for name in _elf(queue.pop(), profile.elf_machine)["needed"]:
                if name in seen:
                    continue
                location = cache.get(name)
                if location is None:
                    _shape(
                        "a provider library is not resolvable through ld.so.cache: "
                        f"{name}"
                    )
                seen[name] = location
                queue.append(os.path.realpath(location))
        return seen

    libraries = {**closure(node), **closure(addon)}
    files: list[BoundFile] = []

    def bind(key: str, host: str, mode: int) -> None:
        _require_regular(os.path.realpath(host))
        digest, size = _file_digest(os.path.realpath(host))
        files.append(BoundFile(key, os.path.realpath(host), digest, size, mode))

    bind(BUNDLE + "/node", node, 0o555)
    bind(BUNDLE + "/package.json", os.path.join(root, "package.json"), 0o444)
    bind(LD_CACHE, LD_CACHE_HOST, 0o444)
    for _name, location in sorted(libraries.items()):
        if os.path.realpath(location) == loader_real:
            continue  # the loader satisfies its own soname
        bind(location, location, 0o555)
    total = 0
    library_root = os.path.join(root, "lib")
    for directory, names, filenames in os.walk(library_root, followlinks=False):
        names.sort()
        for name in names:
            if os.path.islink(os.path.join(directory, name)):
                _shape("the CodeGraph bundle tree contains a directory link")
        for name in sorted(filenames):
            host = os.path.join(directory, name)
            if os.path.islink(host):
                _shape("the CodeGraph bundle tree contains a file link")
            relative = os.path.relpath(host, library_root).replace(os.sep, "/")
            bind(
                f"{BUNDLE}/lib/{relative}",
                host,
                0o555 if name.endswith(".node") else 0o444,
            )
            total += files[-1].size
            if len(files) > MAXIMUM_BUNDLE_FILES or total > MAXIMUM_BUNDLE_BYTES:
                _shape("the CodeGraph bundle exceeds its declared bound")
    if ENTRY not in {item.key for item in files}:
        _shape("the CodeGraph bundle has no reviewed entry point")
    version = json.loads(_read(os.path.join(root, "package.json"), 1 << 20)).get(
        "version"
    )
    if version != shape_version:
        _shape("the CodeGraph bundle version changed while it was bound")
    bound = {item.key: item.digest for item in files}
    observed = {
        "platform_package": bound.get(BUNDLE + "/package.json"),
        "node": bound.get(BUNDLE + "/node"),
        "addon": bound.get(BUNDLE + "/lib/kernel/codegraph-kernel.node"),
        "interpreter": interpreter,
        "lib_tree": lib_tree_digest(
            (key[len(BUNDLE + "/lib/") :], digest)
            for key, digest in bound.items()
            if key.startswith(BUNDLE + "/lib/")
        ),
    }
    for pin in BUNDLE_PINS:
        if pin in shape and observed[pin] != shape[pin]:
            _shape(
                f"the CodeGraph bundle {pin} is not the reviewed "
                f"{machine} {shape_version} bytes"
            )
    loader_bytes = _read(loader_real)
    if (
        len(loader_bytes) < 64
        or loader_bytes[:4] != b"\x7fELF"
        or struct.unpack_from("<H", loader_bytes, 18)[0] != profile.elf_machine
    ):
        _shape("the PT_INTERP loader is not the profile's ELF machine")
    loader_digest = "sha256:" + hashlib.sha256(loader_bytes).hexdigest()
    loader_size = len(loader_bytes)
    loader = BoundFile(interpreter, loader_real, loader_digest, loader_size, 0o100)
    env_digest = (
        _file_digest(os.path.realpath("/usr/bin/env"))[0]
        if os.path.exists("/usr/bin/env")
        else None
    )
    path_node = shutil.which("node", path=search_path)
    case_a = {
        "configured": configured,
        "shim": [shim, _file_digest(shim)[0]],
        "shebang_interpreter": ["/usr/bin/env", env_digest],
        "path_node": [
            path_node,
            _file_digest(os.path.realpath(path_node))[0] if path_node else None,
        ],
        "executed": False,
    }
    launcher_digest = _file_digest(launcher)[0]
    argv_prefix = (interpreter, BUNDLE + "/node", *NODE_FLAGS, ENTRY)
    identity = (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                {
                    "schema": "literate-ai/c2-case-c-binding@1",
                    "case_a": case_a,
                    "launcher": launcher_digest,
                    "loader": loader.row(),
                    "files": sorted(item.row() for item in files),
                    "version": version,
                    "argv_prefix": list(argv_prefix),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
    )
    return CaseCBinding(
        configured,
        case_a,
        launcher_digest,
        loader,
        tuple(files),
        version,
        argv_prefix,
        identity,
    )


def seal_binding(binding: CaseCBinding, deadline=None):
    """Seal every bound file from its ACTUAL bytes (exact write, read back,
    bound digest required). Returns ``(loader, {key: SealedObject})``."""
    from literate_ai.source_intelligence_broker import reserve_descriptors, seal_exact

    sealed = {}
    try:
        with reserve_descriptors(len(binding.files) + 1):
            for item in binding.files:
                data = read_finite(
                    item.host,
                    limit=MAXIMUM_BUNDLE_BYTES,
                    code=CHANGED,
                    deadline=deadline,
                )
                sealed[item.key] = seal_exact(
                    item.key, data, item.mode, expected=item.digest
                )
            data = read_finite(
                binding.loader.host,
                limit=MAXIMUM_BUNDLE_BYTES,
                code=CHANGED,
                deadline=deadline,
            )
            loader = seal_exact(
                "loader", data, binding.loader.mode, expected=binding.loader.digest
            )
    except BaseException:
        for value in sealed.values():
            os.close(value.fd)
        raise
    return loader, sealed


__all__ = [
    "BoundFile",
    "CaseCBinding",
    "PROFILE_UNREVIEWED",
    "derive_case_c",
    "seal_binding",
]

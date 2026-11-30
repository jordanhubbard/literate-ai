"""A disposable private copy of the running shared-libpython CPython runtime.

Toolchain custody tests replace and modify runtime files. They must never touch the
real interpreter, so they run a copy: the executable stub, its ``libpython`` and the
startup ``encodings`` package, with the copied stub's ELF run path rewritten to
``$ORIGIN/../lib`` so it maps the private ``libpython``. The remaining standard
library is linked read-only. Hosts whose runtime is not
a dynamically linked little-endian ELF64 shared-libpython CPython skip.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import sysconfig
import unittest
from pathlib import Path

_PRIVATE_RUN_PATH = b"$ORIGIN/../lib"
_DT_STRTAB, _DT_RPATH, _DT_RUNPATH = 5, 15, 29


def _mapped_libraries() -> list[Path]:
    found = []
    with open("/proc/self/maps", encoding="utf-8", errors="surrogateescape") as maps:
        for line in maps:
            parts = line.split(None, 5)
            if len(parts) == 6 and "x" in parts[1] and parts[5].startswith("/"):
                path = Path(parts[5].rstrip("\n"))
                if path not in found:
                    found.append(path)
    return found


def _rewrite_run_path(path: Path) -> bool:
    data = bytearray(path.read_bytes())
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return False
    (phoff,) = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    loads, dynamic = [], None
    for index in range(phnum):
        base = phoff + index * phentsize
        kind, _flags, offset, vaddr, _paddr, filesz = struct.unpack_from(
            "<IIQQQQ", data, base
        )
        if kind == 1:
            loads.append((vaddr, offset, filesz))
        elif kind == 2:
            dynamic = (offset, filesz)
    if dynamic is None:
        return False
    entries = {}
    for cursor in range(dynamic[0], dynamic[0] + dynamic[1], 16):
        tag, value = struct.unpack_from("<qQ", data, cursor)
        if tag == 0:
            break
        entries.setdefault(tag, value)
    if _DT_STRTAB not in entries:
        return False
    strtab = next(
        (
            offset + entries[_DT_STRTAB] - vaddr
            for vaddr, offset, size in loads
            if vaddr <= entries[_DT_STRTAB] < vaddr + size
        ),
        None,
    )
    rewritten = False
    for tag in (_DT_RPATH, _DT_RUNPATH):
        if tag not in entries or strtab is None:
            continue
        start = strtab + entries[tag]
        end = data.index(0, start)
        if end - start < len(_PRIVATE_RUN_PATH):
            return False
        data[start : start + len(_PRIVATE_RUN_PATH) + 1] = _PRIVATE_RUN_PATH + b"\0"
        rewritten = True
    if rewritten:
        path.write_bytes(bytes(data))
    return rewritten


class PrivatePythonRuntime:
    """Paths of one private runtime copy rooted at ``root``."""

    def __init__(self, root: Path) -> None:
        if not sys.platform.startswith("linux"):
            raise unittest.SkipTest("private runtime copies need Linux /proc maps")
        runtime = Path(os.path.realpath(getattr(sys, "_base_executable", "")))
        libraries = [
            path for path in _mapped_libraries() if path.name.startswith("libpython")
        ]
        stdlib = Path(sysconfig.get_path("stdlib"))
        if not runtime.is_file() or len(libraries) != 1 or not stdlib.is_dir():
            raise unittest.SkipTest("runtime is not a shared-libpython CPython")
        version = f"python{sys.version_info.major}.{sys.version_info.minor}"
        self.root = root
        self.executable = root / "bin" / version
        self.library = root / "lib" / libraries[0].name
        self.stdlib = root / "lib" / version
        self.executable.parent.mkdir(parents=True)
        self.stdlib.mkdir(parents=True)
        shutil.copyfile(runtime, self.executable)
        shutil.copyfile(libraries[0], self.library)
        self.executable.chmod(0o755)
        self.library.chmod(0o644)
        if not _rewrite_run_path(self.executable):
            raise unittest.SkipTest("runtime has no rewritable ELF run path")
        shutil.copy2(stdlib / "os.py", self.stdlib / "os.py")
        shutil.copytree(
            stdlib / "encodings",
            self.stdlib / "encodings",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        for directory, _names, files in os.walk(self.stdlib):
            Path(directory).chmod(0o755)
            for name in files:
                (Path(directory) / name).chmod(0o644)
        # The rest of the standard library (the selection probe imports json) is
        # only read, so it is linked rather than copied.
        for entry in stdlib.iterdir():
            if not (self.stdlib / entry.name).exists() and entry.name != "__pycache__":
                (self.stdlib / entry.name).symlink_to(entry)
        mapped = subprocess.run(
            [
                str(self.executable),
                "-I",
                "-S",
                "-c",
                "print(open('/proc/self/maps').read())",
            ],
            env={},
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if mapped.returncode != 0 or str(self.library) not in mapped.stdout:
            raise unittest.SkipTest("private runtime copy does not map its libpython")
        if str(libraries[0]) in mapped.stdout:
            raise AssertionError("private runtime copy mapped the real libpython")

    @property
    def utf_8(self) -> Path:
        return self.stdlib / "encodings" / "utf_8.py"


def flip_last_byte(path: Path, *, restore_mtime: bool = True) -> None:
    """Change one byte in place, then restore the original access/modify times."""

    before = path.stat()
    with path.open("r+b") as stream:
        stream.seek(-1, os.SEEK_END)
        value = stream.read(1)
        stream.seek(-1, os.SEEK_END)
        stream.write(bytes([value[0] ^ 0xFF]))
    if restore_mtime:
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def rename_replace(path: Path, content: bytes) -> None:
    """Atomically replace ``path`` with a new inode holding ``content``."""

    staged = path.with_name(path.name + ".staged")
    staged.write_bytes(content)
    shutil.copymode(path, staged)
    os.replace(staged, path)


def preload_candidate(directory: Path) -> Path:
    """A private copy of a plain C library the runtime does not otherwise map."""

    for path in _mapped_libraries():
        if path.name.startswith(("libz.", "libbz2.", "liblzma.", "libexpat.")):
            target = directory / path.name
            shutil.copyfile(path, target)
            return target
    raise unittest.SkipTest("no plain C library is available to preload")

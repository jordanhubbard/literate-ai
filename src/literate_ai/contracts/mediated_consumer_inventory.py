"""Reviewed module inventory of each mediated consumer profile's runtime (S4d item 3).

A zero-child consumer cannot run the runtime, so it binds the producer's
reported built-in and frozen modules to this reviewed inventory of the pinned
runtime instead: ``sys.builtin_module_names`` and the frozen-module table
(``_imp._frozen_module_names()``) of the exact runtime whose ``libpython``
digest is named here, recorded once by a reviewer from that runtime with
``-I -S``. Both are compiled into ``libpython``; the consumer holds that file
at its approved digest, and refuses unless this entry names the same digest.

Membership is bounded, not exact: which of these the child actually imported
is its behaviour, which the signed S records and the open
``consumer-subject-not-observed`` residual still covers.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RuntimeModuleInventory:
    runtime: str
    libpython: str
    libpython_digest: str
    builtin_modules: tuple[str, ...]
    frozen_modules: tuple[str, ...]


_PY315_BUILTIN = (
    "_abc",
    "_ast",
    "_asyncio",
    "_codecs",
    "_collections",
    "_contextvars",
    "_datetime",
    "_functools",
    "_imp",
    "_io",
    "_locale",
    "_opcode",
    "_operator",
    "_signal",
    "_sre",
    "_stat",
    "_string",
    "_suggestions",
    "_symtable",
    "_sysconfig",
    "_thread",
    "_tokenize",
    "_tracemalloc",
    "_types",
    "_typing",
    "_warnings",
    "_weakref",
    "atexit",
    "builtins",
    "errno",
    "faulthandler",
    "gc",
    "itertools",
    "marshal",
    "posix",
    "pwd",
    "sys",
    "time",
)

_PY315_FROZEN = (
    "__hello__",
    "__hello_alias__",
    "__hello_only__",
    "__phello__",
    "__phello__.__init__",
    "__phello__.ham",
    "__phello__.ham.__init__",
    "__phello__.ham.eggs",
    "__phello__.spam",
    "__phello_alias__",
    "__phello_alias__.spam",
    "_collections_abc",
    "_frozen_importlib",
    "_frozen_importlib_external",
    "_sitebuiltins",
    "abc",
    "codecs",
    "genericpath",
    "importlib.machinery",
    "importlib.util",
    "io",
    "linecache",
    "ntpath",
    "os",
    "posixpath",
    "runpy",
    "site",
    "stat",
    "zipimport",
)

RUNTIME_MODULE_INVENTORIES: tuple[RuntimeModuleInventory, ...] = (
    RuntimeModuleInventory(
        runtime="homebrew-python-3.15.2-linux-aarch64-shared",
        libpython=(
            "/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2/lib/"
            "libpython3.15.so.1.0"
        ),
        libpython_digest=(
            "sha256:38662c936eb9fcc87acb4946e8044e5bd8952e7923403a331fbeb8752faa62b7"
        ),
        builtin_modules=_PY315_BUILTIN,
        frozen_modules=_PY315_FROZEN,
    ),
)


def runtime_module_inventory(runtime_name: str) -> RuntimeModuleInventory | None:
    matches = [
        item for item in RUNTIME_MODULE_INVENTORIES if item.runtime == runtime_name
    ]
    return matches[0] if len(matches) == 1 else None


__all__ = [
    "RUNTIME_MODULE_INVENTORIES",
    "RuntimeModuleInventory",
    "runtime_module_inventory",
]

"""Reviewed module inventory of each mediated consumer profile's runtime (S4d item 3).

A zero-child consumer cannot run the runtime, so it binds the producer's
reported built-in and frozen modules to this reviewed inventory of the pinned
runtime instead: ``sys.builtin_module_names`` and the frozen-module table
(``_imp._frozen_module_names()``) of the exact runtime whose ``libpython``
digest is named here, recorded once by a reviewer from that runtime with
``-I -S``. Both are compiled into ``libpython``; the consumer holds that file
at its approved digest, and refuses unless this entry names the same digest.

It also records the runtime's ``sys`` facts exactly as a mediated subject
reports them (``builders.python._mediated_runtime_facts``: the startup
archive path replaced by its placeholder) and the runtime's E-v2 toolchain
identity, recorded once by a reviewer from a mediated run of that runtime.
The consumer additionally requires the facts it can derive from the
supported-runtime contract (executable, prefixes, stdlib directory, version,
cache tag) to agree with this record.

Module membership is bounded, not exact: which of these the child actually imported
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
    # ``sys.modules`` aliases of a frozen module that a module of this
    # runtime installs (alias, frozen module, installing module); the child
    # reports the alias with a frozen origin. Each is verified against the
    # pinned stdlib source of the installer (a literal
    # ``sys.modules['<alias>'] = <module>`` assignment) and was observed with
    # the pinned interpreter under ``-I -S``.
    frozen_aliases: tuple[tuple[str, str, str], ...]
    # The pinned runtime's sys facts as the mediated subject records them
    # (``_mediated_runtime_facts``), and its E-v2 toolchain identity.
    runtime_facts: tuple[tuple[str, str], ...]
    toolchain_identity: str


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

_PY315_RUNTIME_FACTS = (
    (
        "base_exec_prefix",
        "'/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2'",
    ),
    (
        "base_prefix",
        "'/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2'",
    ),
    (
        "byteorder",
        "'little'",
    ),
    (
        "exec_prefix",
        "'/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2'",
    ),
    (
        "executable",
        ("'/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2/bin/python3.15'"),
    ),
    (
        "filesystem_encoding",
        "('utf-8', 'surrogateescape')",
    ),
    (
        "flags",
        (
            "sys.flags(debug=0, inspect=0, interactive=0, optimize=0, don"
            "t_write_bytecode=1, no_user_site=1, no_site=1, ignore_enviro"
            "nment=0, verbose=0, bytes_warning=0, quiet=0, hash_randomiza"
            "tion=0, isolated=0, dev_mode=False, utf8_mode=1, warn_defaul"
            "t_encoding=0, safe_path=True, int_max_str_digits=4300)"
        ),
    ),
    (
        "float_info",
        (
            "sys.float_info(max=1.7976931348623157e+308, max_exp=1024, ma"
            "x_10_exp=308, min=2.2250738585072014e-308, min_exp=-1021, mi"
            "n_10_exp=-307, dig=15, mant_dig=53, epsilon=2.22044604925031"
            "3e-16, radix=2, rounds=1)"
        ),
    ),
    (
        "hash_info",
        (
            "sys.hash_info(width=64, modulus=2305843009213693951, inf=314"
            "159, nan=0, imag=1000003, algorithm='siphash13', hash_bits=6"
            "4, seed_bits=128, cutoff=0)"
        ),
    ),
    (
        "implementation",
        "('cpython', 'cpython-315')",
    ),
    (
        "int_info",
        (
            "sys.int_info(bits_per_digit=30, sizeof_digit=4, default_max_"
            "str_digits=4300, str_digits_check_threshold=640)"
        ),
    ),
    (
        "maxsize",
        "9223372036854775807",
    ),
    (
        "meta_path",
        "['BuiltinImporter', 'FrozenImporter', 'PathFinder']",
    ),
    (
        "path",
        (
            "['<startup-archive>', '/home/linuxbrew/.linuxbrew/Cellar/pyt"
            "hon@3.15/3.15.2/lib/python315.zip', '/home/linuxbrew/.linuxb"
            "rew/Cellar/python@3.15/3.15.2/lib/python3.15', '/home/linuxb"
            "rew/.linuxbrew/Cellar/python@3.15/3.15.2/lib/python3.15/lib-"
            "dynload']"
        ),
    ),
    (
        "path_hooks",
        ("['zipimporter', 'FileFinder.path_hook.<locals>.path_hook_for_FileFinder']"),
    ),
    (
        "platlibdir",
        "'lib'",
    ),
    (
        "prefix",
        "'/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2'",
    ),
    (
        "pycache_prefix",
        "None",
    ),
    (
        "recursion_limit",
        "1000",
    ),
    (
        "stdlib_dir",
        ("'/home/linuxbrew/.linuxbrew/Cellar/python@3.15/3.15.2/lib/python3.15'"),
    ),
    (
        "version",
        "'3.15.2 (main, Oct 25 2026, 16:57:51) [GCC 13.3.0]'",
    ),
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
        frozen_aliases=(
            ("collections.abc", "_collections_abc", "collections"),
            ("importlib._bootstrap", "_frozen_importlib", "importlib"),
            (
                "importlib._bootstrap_external",
                "_frozen_importlib_external",
                "importlib",
            ),
            ("os.path", "posixpath", "os"),
        ),
        runtime_facts=_PY315_RUNTIME_FACTS,
        # The DIRECT-runtime toolchain (P2, row 9 front door): discovered with
        # the reviewed runtime executable itself as the pinned command, so the
        # launcher is the runtime and no virtual-environment launcher path is
        # bound. It still binds the libpython path, digest, device and inode.
        toolchain_identity=(
            "sha256:19d8b9d4514c162e9d0432254b9ef41a9c0fb205306f764e4e8b40510eac1aca"
        ),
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

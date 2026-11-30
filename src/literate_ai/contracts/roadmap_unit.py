"""Reviewed contract for the fresh-only standalone roadmap semantic unit.

This file is a REVIEWED contract, not an analyzer. It names the exact approved
bytes of the unit modules and of the child bootstrap, the execution shape, and
the APIs that a human or agent reviewer confirmed against those exact bytes for
the PASS path. Nothing here inspects code: a module whose served bytes differ
from its approved digest is Unknown, and the contract never qualifies a new or
edited module automatically. Changing a unit module or the bootstrap requires a
new review of the changed bytes and an update of this file, which lives under
the lifecycle-driver trusted computing base.

The unit runs fresh only. Its outcome is an observation compared with the
canonical in-package gate; it authorizes no coverage, marker, record, trust,
signing, skip or reuse decision. See ADR 0077.
"""

from __future__ import annotations

from dataclasses import dataclass

from .identity import canonical_identity

ROADMAP_UNIT_CONTRACT_SCHEMA = "literate-ai/roadmap-semantic-unit-contract@1"


@dataclass(frozen=True, slots=True)
class ApprovedUnitModule:
    """One unit module: canonical dotted name, package-relative path, bytes."""

    name: str
    relative_path: str
    digest: str


# Registration order is dependency order; each module imports earlier ones only
# through ``from X import Y`` under these canonical names.
APPROVED_UNIT_MODULES = (
    ApprovedUnitModule(
        "literate_ai.application.roadmap_paths",
        "application/roadmap_paths.py",
        "sha256:a882b5540d349859b28d5749ce137e8199608210c8216d159f6eeba9ebb0cec9",
    ),
    ApprovedUnitModule(
        "literate_ai.application.roadmap_dependencies",
        "application/roadmap_dependencies.py",
        "sha256:8bf9c1d48575cc8524327bbb63b970c628acc3a6c7fe2112ad7472c529aacdc7",
    ),
    ApprovedUnitModule(
        "literate_ai.application.roadmap_unit",
        "application/roadmap_unit.py",
        "sha256:c5487886e229a67692325e0643544532ddcc73dbc0bc69ec28413eb3eeeb718a",
    ),
)

# sha256 of the UTF-8 bytes of the child bootstrap source in
# ``literate_ai.adapters.roadmap_unit``.
APPROVED_BOOTSTRAP_DIGEST = (
    "sha256:92e74b7ce1c4870959b9b18c38dbd630d1b9144422c755ad1fed596fb247a89f"
)

UNIT_ENTRY = "literate_ai.application.roadmap_unit:validate_posix_project_roadmap"

# The unit form is a restricted Linux refinement; other platforms are Unknown.
SUPPORTED_PLATFORM = "linux"

# The child runs the toolchain's runtime executable directly with these flags and
# exactly this environment: no PATH, HOME, TMPDIR, credentials or PYTHON* hooks.
INTERPRETER_FLAGS = ("-S", "-s", "-B", "-P")
CONSTRUCTED_ENVIRONMENT = (
    ("LC_ALL", "C"),
    ("PYTHONDONTWRITEBYTECODE", "1"),
    ("PYTHONHASHSEED", "0"),
    ("PYTHONNOUSERSITE", "1"),
    ("PYTHONSAFEPATH", "1"),
    ("PYTHONUTF8", "1"),
    ("TZ", "UTC0"),
)
# Runtime facts the child must report; any other value is Unknown.
EXPECTED_RUNTIME_FLAGS = (
    ("dont_write_bytecode", 1),
    ("hash_randomization", 0),
    ("ignore_environment", 0),
    ("isolated", 0),
    ("no_site", 1),
    ("no_user_site", 1),
    ("safe_path", True),
    ("utf8_mode", 1),
)
# Every extension-module import in the child is refused after the bootstrap
# installs its finder, so ``bisect`` and ``json`` use their pure-Python forms.
EXTENSION_MODULES_REFUSED = True
# Package objects that must never exist in the child.
FORBIDDEN_PARENT_PACKAGES = ("literate_ai", "literate_ai.application")

# One read request per child run at most; the selection reads at most five
# coordinates (policy, manifest, queue, conventional queue, additional queue).
MAXIMUM_CHILD_RUNS = 8

# Reviewed against the exact approved bytes above, PASS path only.
ALLOWED_PASS_PATH_APIS = (
    "re.compile",
    "re.fullmatch",
    "re.match",
    "re.split",
    "re.escape",
    "re.findall",
    "re.M",
    "re.I",
    "re.Pattern.finditer",
    "re.Pattern.findall",
    "re.Pattern.fullmatch",
    "re.Pattern.match",
    "re.Pattern.search",
    "re.Match.__getitem__",
    "re.Match.start",
    "re.Match.end",
    "re.Match.span",
    "bisect.bisect_right (pure-Python fallback; _bisect refused)",
    "dataclasses.dataclass (frozen=True, slots=True, string annotations)",
    "collections.abc.Mapping (isinstance only)",
    "json.loads (pure-Python decoder; _json refused)",
    "json.JSONDecodeError (caught only to refuse as unsupported)",
    "bytes.decode('utf-8')",
    "str methods: splitlines, rstrip, lstrip, strip, find, startswith, "
    "removesuffix, expandtabs, split, join, slicing, f-string formatting",
    "container methods: dict.get, dict.items, dict.pop, dict.setdefault, "
    "set.add, set.update, list.append, list.extend, list.pop",
    "builtins: len, sum, map, reversed, range, iter, next, isinstance, type, "
    "set, frozenset, tuple, list, dict, sorted, min, max, any, zip",
    "the injected read port (the only data input)",
)
# Imported by an approved module but never called on the unit PASS path.
IMPORTED_NOT_CALLED = (
    "pathlib.PurePath (canonical validate_project_roadmap selection only)",
)

PASS_PATH_ASSUMPTIONS = (
    "no file, environment, clock, randomness or process access by unit code",
    "all roadmap data comes from the injected read port",
    "set iteration feeds only order-independent aggregation; hash seed is 0",
    "regular expressions use str patterns; no locale-dependent matching",
    "dataclass resolves sys.modules[cls.__module__], the canonical registration",
    "json duplicate keys resolve deterministically, last value wins",
    "only PASS and RoadmapDependencyError outcomes are observations; any other "
    "exception, an unsupported coordinate, or a refused read is Unknown",
    "a JSON syntax error is Unknown: pure-Python decoder messages can differ "
    "from the native decoder used by the canonical gate",
)

# Stated residuals; none of these is claimed by this contract.
NOT_CLAIMED = (
    "the stdlib closure is imported from the runtime's own files and is not "
    "served, digested or reviewed per module",
    "native images, startup sources and mappings are not held or compared",
    "project context and manifest are not held: the framework directory comes "
    "from one unheld ProjectConfigurationStore.context call that is never pinned, "
    "snapshotted or rechecked; only the roadmap coordinates read are held "
    "(residual until S4)",
    "the call deadline bounds runtime discovery and child runs only; project "
    "context lookup and local custody checks are ordinary bounded file work",
    "no sandbox: the child is an ordinary process of the invoking user",
    "a double run that agrees is a sanity check, not proof of determinism",
    "no coverage, marker, record, signing, trust, skip or reuse authority",
)


# --- Bound observation (TEST-CACHE-001 S4a) ------------------------------------
#
# A separately identified execution of the same approved unit modules in which
# the parent observes the SAME child at two handshakes, serves the standard
# library from pinned bytes, loads the startup sources from a sealed memfd
# archive and binds the project context through its existing owners. Every
# bound result is Unknown and nothing is published: no keys, signing, trust,
# store, index, Bound coverage or SKIP. ``CLOSED_BY_CONTRACT`` is empty, so the
# residual gate stays open (S4d).

ROADMAP_BOUND_UNIT_CONTRACT_SCHEMA = "literate-ai/roadmap-bound-unit-contract@1"
ROADMAP_BOUND_UNIT_CONTRACT_VERSION = "1.0.0"

# sha256 of the UTF-8 bytes of ``ROADMAP_BOUND_UNIT_BOOTSTRAP`` and of the
# execution-subject report that runs before it in the same child.
APPROVED_BOUND_BOOTSTRAP_DIGEST = (
    "sha256:ee25bd63ebfb88faf893470876de6b7104161e5c2471ae680f2eb6eddaf8e2e4"
)
APPROVED_SUBJECT_REPORT_DIGEST = (
    "sha256:2b0f82bddb000c168dbce85d2f08e2d084ee97d1afd4d9de87feacc0cbd1b8eb"
)

# The startup sources the sealed archive carries, as members of the runtime's
# own stdlib directory, and the module each one must load as.
STARTUP_ARCHIVE_MODULES = (
    ("encodings", "encodings/__init__.py"),
    ("encodings.aliases", "encodings/aliases.py"),
    ("encodings.utf_8", "encodings/utf_8.py"),
)
STARTUP_ARCHIVE_PLACEHOLDER = "<startup-archive>"
# The recorded child environment: the constructed one plus the archive path,
# whose descriptor number is replaced by the placeholder.
BOUND_ENVIRONMENT = tuple(
    sorted((*CONSTRUCTED_ENVIRONMENT, ("PYTHONPATH", STARTUP_ARCHIVE_PLACEHOLDER)))
)
# Module kinds a bound child may report; anything else is Unknown.
BOUND_MODULE_KINDS = (
    "built-in",
    "frozen",
    "served",
    "served-stdlib",
    "startup-archive",
)
# Each missing stdlib module or roadmap coordinate costs one fresh child.
MAXIMUM_BOUND_CHILD_RUNS = 96
# Residuals a reviewed contract has closed. None is: S4d decides. This is the
# single definition shared by the bound unit (S4a) and the runtime-input binding
# (S4b). No residual closure has been accepted by review (S4 design review,
# item 1): a finite trace plus equal map snapshots establishes neither transient
# loader activity nor unmapped native reads. Keep this empty until a separate
# review.
CLOSED_BY_CONTRACT: frozenset[str] = frozenset()

BOUND_NOT_CLAIMED = (
    "every bound result is Unknown: the residual gate is open and publication "
    "is disabled (no keys, signing, trust, store, index, Bound or SKIP)",
    "in an unmediated run, transient loader activity between the ready and "
    "result snapshots and native reads of files that are never mapped are not "
    "observed; a mediated run closes those S1 residuals only through "
    "MEDIATED_SUBJECT_CLOSURES and kernel-provided-inputs only through "
    "KERNEL_INPUTS_CLOSURE (the final child's live, complete witness)",
    "the supported-runtime entry and the loader inputs of section 2.3 are not "
    "bound (S4b); the runtime's executable images are observed per run",
    "stdlib modules are served from the runtime's stdlib directory only; "
    "extension modules, sourceless modules, zip and site entries that the "
    "canonical PathFinder would consult are not reproduced",
    "the stdlib directory and startup sources are located by one archive-free "
    "probe child of the same runtime",
    "no sandbox: the child is an ordinary process of the invoking user",
)


def roadmap_bound_unit_contract_document() -> dict[str, object]:
    return {
        "schema": ROADMAP_BOUND_UNIT_CONTRACT_SCHEMA,
        "version": ROADMAP_BOUND_UNIT_CONTRACT_VERSION,
        "unit_contract": roadmap_unit_contract_identity(),
        "bootstrap_digest": APPROVED_BOUND_BOOTSTRAP_DIGEST,
        "subject_report_digest": APPROVED_SUBJECT_REPORT_DIGEST,
        "flags": list(INTERPRETER_FLAGS),
        "environment": [list(item) for item in BOUND_ENVIRONMENT],
        "runtime_flags": [list(item) for item in EXPECTED_RUNTIME_FLAGS],
        "startup_archive_modules": [list(item) for item in STARTUP_ARCHIVE_MODULES],
        "module_kinds": list(BOUND_MODULE_KINDS),
        "maximum_child_runs": MAXIMUM_BOUND_CHILD_RUNS,
        "closed_by_contract": list(CLOSED_BY_CONTRACT),
        "not_claimed": list(BOUND_NOT_CLAIMED),
    }


def roadmap_bound_unit_contract_identity() -> str:
    return canonical_identity(roadmap_bound_unit_contract_document()).uri


def roadmap_unit_contract_document() -> dict[str, object]:
    return {
        "schema": ROADMAP_UNIT_CONTRACT_SCHEMA,
        "modules": [
            {"name": item.name, "path": item.relative_path, "digest": item.digest}
            for item in APPROVED_UNIT_MODULES
        ],
        "bootstrap_digest": APPROVED_BOOTSTRAP_DIGEST,
        "entry": UNIT_ENTRY,
        "platform": SUPPORTED_PLATFORM,
        "flags": list(INTERPRETER_FLAGS),
        "environment": [list(item) for item in CONSTRUCTED_ENVIRONMENT],
        "runtime_flags": [list(item) for item in EXPECTED_RUNTIME_FLAGS],
        "extension_modules_refused": EXTENSION_MODULES_REFUSED,
        "forbidden_parent_packages": list(FORBIDDEN_PARENT_PACKAGES),
        "maximum_child_runs": MAXIMUM_CHILD_RUNS,
        "allowed_pass_path_apis": list(ALLOWED_PASS_PATH_APIS),
        "imported_not_called": list(IMPORTED_NOT_CALLED),
        "pass_path_assumptions": list(PASS_PATH_ASSUMPTIONS),
        "not_claimed": list(NOT_CLAIMED),
    }


def roadmap_unit_contract_identity() -> str:
    return canonical_identity(roadmap_unit_contract_document()).uri


# ---------------------------------------------------------------------------
# Supported runtimes (TEST-CACHE-001 S4b). REVIEWED data, separate from the unit
# contract document above so that unit-contract edits and runtime entries are
# reviewed independently.
#
# One entry names one exact runtime by digest and the inputs its dynamic loader
# and interpreter consulted when the unit ran, as traced under the exact unit
# flags and constructed environment (strace -f, evidence of finite runs, not
# proof). A runtime that is not listed is Unknown. Every listed loader input
# carries its binding through an existing owner:
#
# - ``pin``: PinnedInputClosure.pin of the exact bytes, approved by digest;
# - ``pin_absent``: PinnedInputClosure.pin_absent of an ENOENT below an explicit,
#   out-of-root boundary;
# - ``held``: an S1 held descriptor (open_held_file/held_descriptor_digest) whose
#   digest is approved when ``digest`` is set, and otherwise observed and folded
#   per run (host libraries and caches); a held DIRECTORY landmark keeps its
#   identity through capture_directory_ancestries, the owner pin_absent uses.
#
# Binding these inputs does NOT close any residual: the result stays Unknown.
# ---------------------------------------------------------------------------

SUPPORTED_RUNTIME_SCHEMA = "literate-ai/roadmap-unit-supported-runtime@1"

LOADER_INPUT_PIN = "pin"
LOADER_INPUT_PIN_ABSENT = "pin_absent"
LOADER_INPUT_HELD = "held"
LOADER_INPUT_BINDINGS = (LOADER_INPUT_PIN, LOADER_INPUT_PIN_ABSENT, LOADER_INPUT_HELD)


@dataclass(frozen=True, slots=True)
class ApprovedRuntimeFile:
    """One runtime file: module, path relative to ``stdlib_dir``, sha256."""

    module: str
    relative_path: str
    digest: str


@dataclass(frozen=True, slots=True)
class RuntimeLoaderInput:
    """One loader or interpreter input, its explicit boundary and binding."""

    role: str
    path: str
    boundary: str
    binding: str
    digest: str | None = None
    directory: bool = False

    def __post_init__(self) -> None:
        if self.binding not in LOADER_INPUT_BINDINGS:
            raise ValueError(f"unknown loader-input binding: {self.binding}")
        if not (self.path.startswith("/") and self.boundary.startswith("/")):
            raise ValueError("loader-input paths and boundaries must be absolute")
        if self.path == self.boundary or not self.path.startswith(
            self.boundary.rstrip("/") + "/"
        ):
            raise ValueError("loader-input path must lie below its boundary")
        if self.binding == LOADER_INPUT_PIN and self.digest is None:
            raise ValueError("a pinned loader input needs an approved digest")
        if self.binding == LOADER_INPUT_PIN_ABSENT and self.digest is not None:
            raise ValueError("an absent loader input has no digest")
        if self.directory and (self.binding != LOADER_INPUT_HELD or self.digest):
            raise ValueError("a directory landmark is held by identity only")

    def to_dict(self) -> dict[str, object]:
        return {
            "role": self.role,
            "path": self.path,
            "boundary": self.boundary,
            "binding": self.binding,
            "digest": self.digest,
            "directory": self.directory,
        }


@dataclass(frozen=True, slots=True)
class SupportedRuntime:
    """One reviewed runtime for the unit. Host library digests are not approved.

    ``startup_modules`` and ``stdlib_closure`` are the SOURCE files the unit's
    loaded-module inventory names; ``bytecode`` is the ``__pycache__`` file the
    SourceFileLoader read for each of them (``-B`` stops writes, not reads).
    ``native_images`` is the executable-image shape: the executable's file name
    and each library's soname. ``extension_suffixes`` derives the extension and
    package shadow candidates of every approved module (see
    ``runtime_loader_inputs``). ``unbound_reads`` are kernel-state files the
    trace saw read; no owner can pin them, so they keep a residual open.
    """

    name: str
    platform: str
    machine: str
    runtime_executable: str
    runtime_digest: str
    shared_runtime_libraries: tuple[tuple[str, str], ...]
    version: str
    cache_tag: str
    stdlib_dir: str
    startup_modules: tuple[ApprovedRuntimeFile, ...]
    stdlib_closure: tuple[ApprovedRuntimeFile, ...]
    bytecode: tuple[ApprovedRuntimeFile, ...]
    native_images: tuple[str, ...]
    extension_suffixes: tuple[str, ...]
    loader_inputs: tuple[RuntimeLoaderInput, ...]
    unbound_reads: tuple[str, ...]


_PY315_STARTUP = (
    ApprovedRuntimeFile(
        "encodings",
        "encodings/__init__.py",
        "sha256:849a5e31effe6c647b6d526b92f2f063a67fac36e7750267f721f15e3693de08",
    ),
    ApprovedRuntimeFile(
        "encodings.aliases",
        "encodings/aliases.py",
        "sha256:b831396bf208ed70dd74498c582f2313d6a43f7e8e6cf01c163673a90ebdd310",
    ),
    ApprovedRuntimeFile(
        "encodings.utf_8",
        "encodings/utf_8.py",
        "sha256:ba0cac060269583523ca9506473a755203037c57d466a11aa89a30a5f6756f3d",
    ),
)
_PY315_STDLIB_CLOSURE = (
    ApprovedRuntimeFile(
        "__future__",
        "__future__.py",
        "sha256:981d4c398849f9ebcab72300d9c1fe288fd6d7f28957b3b3fa3a493a5836d95c",
    ),
    ApprovedRuntimeFile(
        "_opcode_metadata",
        "_opcode_metadata.py",
        "sha256:3a451ba73726b21e47424721df8fb42dc43b7e9cc29579cd60e36e9bc2157d7e",
    ),
    ApprovedRuntimeFile(
        "annotationlib",
        "annotationlib.py",
        "sha256:6d56359e05c4995b23ee5a4c105702bad67925eae076f9950dd9522fe2fcfe76",
    ),
    ApprovedRuntimeFile(
        "ast",
        "ast.py",
        "sha256:573d22fefb010c4f2b0d848d74f2599a414f3c767d34164876532c4ba0375b1f",
    ),
    ApprovedRuntimeFile(
        "bisect",
        "bisect.py",
        "sha256:f1cf7b85fc36b5da249813fc5ab97d9464f8cc1bc817f7146206fa2713e35999",
    ),
    ApprovedRuntimeFile(
        "collections",
        "collections/__init__.py",
        "sha256:7a9fbd993f9d43231729980689ec0860fd560690a3399571f216331c32e37abd",
    ),
    ApprovedRuntimeFile(
        "copyreg",
        "copyreg.py",
        "sha256:6376eb5722806396f5842997ac18add369ea9ac3ff4fcfe1460c41a088cac425",
    ),
    ApprovedRuntimeFile(
        "dataclasses",
        "dataclasses.py",
        "sha256:85284c01e378472f3f431bb699c73cf1ccaaff10d122d72c3bd1b75b548dd813",
    ),
    ApprovedRuntimeFile(
        "dis",
        "dis.py",
        "sha256:bfcd5b49946afdc19b8c2c18ed093af2076e6f3f6c1fb65b5d999830d6ff1af2",
    ),
    ApprovedRuntimeFile(
        "enum",
        "enum.py",
        "sha256:f77c8a439a02ea294f465310449b567e0ad82331ce9bec6ea284e9b4d87cca26",
    ),
    ApprovedRuntimeFile(
        "functools",
        "functools.py",
        "sha256:18bf706edd1852f95a3a1dffec05bf543a022a890e18f8079ca6c360c84d488b",
    ),
    ApprovedRuntimeFile(
        "importlib",
        "importlib/__init__.py",
        "sha256:72b07de4133a7e39b2f6a7920465669aa04626f217e800779587bc0713fe002e",
    ),
    ApprovedRuntimeFile(
        "inspect",
        "inspect.py",
        "sha256:c658688867700378d174d2e01c6bfa7419dcbc44f185190c1b37faf037054647",
    ),
    ApprovedRuntimeFile(
        "json",
        "json/__init__.py",
        "sha256:4cc35eb04b789ce4890cffa944829c946e4c5dd032aaa6dc01f53449b250985a",
    ),
    ApprovedRuntimeFile(
        "json.decoder",
        "json/decoder.py",
        "sha256:6a06aad3e054e600b06959e93fe1713f88a4665348ee4a82f553ae5104038329",
    ),
    ApprovedRuntimeFile(
        "json.encoder",
        "json/encoder.py",
        "sha256:2d3ded41ec1251b6334ee2d8a53b3fbb22a05202b7085636c749f99a38d00902",
    ),
    ApprovedRuntimeFile(
        "json.scanner",
        "json/scanner.py",
        "sha256:b8ca5e22d0f8d6a9ade7574f3f7c9dfa9eea2f848a6c0123f96eb454112f854a",
    ),
    ApprovedRuntimeFile(
        "keyword",
        "keyword.py",
        "sha256:c19283cfc26952b350c9dfb75c51bd7d2670c08587dd19b8c63f71179e836ea2",
    ),
    ApprovedRuntimeFile(
        "opcode",
        "opcode.py",
        "sha256:2afb1b49a8f0e8f41e70b5d9192181ea31cb2844c9b298275722f4e698cd0b39",
    ),
    ApprovedRuntimeFile(
        "operator",
        "operator.py",
        "sha256:a9f9910965c31f841caad0447ee47299ac539a371422aefe200c86c60f3b4697",
    ),
    ApprovedRuntimeFile(
        "pathlib",
        "pathlib/__init__.py",
        "sha256:5aa0c2ede47406f28d38c02c82fc573270fd6fab2744c1d9b3ff9b28d8f0d8fd",
    ),
    ApprovedRuntimeFile(
        "pathlib._os",
        "pathlib/_os.py",
        "sha256:dd6ab97af30fe5e1714c5a0e23404324821404abe352a50bb83a465e2284c53b",
    ),
    ApprovedRuntimeFile(
        "re",
        "re/__init__.py",
        "sha256:4884aa60c267974b51e372b547bf13dc0315d7d75fe1f2a9ebd01ddfed24a14b",
    ),
    ApprovedRuntimeFile(
        "re._casefix",
        "re/_casefix.py",
        "sha256:1b12d9136f23db6c3f6f26053fefc15ca964b886838c7b9c1fabf8d2efc1e5c8",
    ),
    ApprovedRuntimeFile(
        "re._compiler",
        "re/_compiler.py",
        "sha256:170f7ff5432b78cdcd2227a01cf8e42110d2184426ebea7395177e9fe7b088ea",
    ),
    ApprovedRuntimeFile(
        "re._constants",
        "re/_constants.py",
        "sha256:42253b3181b81aad6c46392f44a0ab26dcfa31feea411296f43ba16616a1ab0b",
    ),
    ApprovedRuntimeFile(
        "re._parser",
        "re/_parser.py",
        "sha256:a3ae4b5e8442b39d82ac611a11bec6a7367fb47a95b3b5bceaee6e7e9c39883a",
    ),
    ApprovedRuntimeFile(
        "reprlib",
        "reprlib.py",
        "sha256:b04872e10d76252e44eae50cc785eb0fe478491afc4d7f0825a93f82b2eaba5f",
    ),
    ApprovedRuntimeFile(
        "token",
        "token.py",
        "sha256:61d4270311099c8a0c0b2e45fb363fd1c4e347a720bcc25f682b63dc28c34234",
    ),
    ApprovedRuntimeFile(
        "types",
        "types.py",
        "sha256:9343ae6ff9c982d6b0a017f1a2750a11f478dfe2298ab3d73e51f98b88f4ca58",
    ),
)
_PY315_BYTECODE = (
    ApprovedRuntimeFile(
        "__future__",
        "__pycache__/__future__.cpython-315.pyc",
        "sha256:21a4c6e196527ddad7fa8fa1a1fc663affa400dcb8ee8e3ec23124d299579e59",
    ),
    ApprovedRuntimeFile(
        "_opcode_metadata",
        "__pycache__/_opcode_metadata.cpython-315.pyc",
        "sha256:edeb691155304b9c40ce7c75a777a46d6e837be57c7df5fa909f17c0b5d59344",
    ),
    ApprovedRuntimeFile(
        "annotationlib",
        "__pycache__/annotationlib.cpython-315.pyc",
        "sha256:349fc542caead543c76731a680f100aeab69b94061611345123e1ae47cda8a28",
    ),
    ApprovedRuntimeFile(
        "ast",
        "__pycache__/ast.cpython-315.pyc",
        "sha256:fe8302ce0e3eb9fd1a7ca96dee2ac4e55995ac12a25ec3126f7c96569bcd367f",
    ),
    ApprovedRuntimeFile(
        "bisect",
        "__pycache__/bisect.cpython-315.pyc",
        "sha256:60c617364753d42116c451a68502712e323f4a205583c6b74e59e54b6db98421",
    ),
    ApprovedRuntimeFile(
        "collections",
        "collections/__pycache__/__init__.cpython-315.pyc",
        "sha256:e55429c6efe1070689c598bb374c3a3ad57dda56d287930ae0f15a5a416923d3",
    ),
    ApprovedRuntimeFile(
        "copyreg",
        "__pycache__/copyreg.cpython-315.pyc",
        "sha256:15ad8df913dc00a0c3cae4ffe67b962d487136feb566454df5897258f4178e63",
    ),
    ApprovedRuntimeFile(
        "dataclasses",
        "__pycache__/dataclasses.cpython-315.pyc",
        "sha256:c0638017cfbff978753b3128042344a793dc9b4b04374f4d2819aaf3a6ac0b17",
    ),
    ApprovedRuntimeFile(
        "dis",
        "__pycache__/dis.cpython-315.pyc",
        "sha256:7f90eeebd6d4d31ce0059f8991c7b74dd413c3eb11271cfc7b5b2b89c9b7f7c5",
    ),
    ApprovedRuntimeFile(
        "encodings",
        "encodings/__pycache__/__init__.cpython-315.pyc",
        "sha256:52022a7ae2b8cb3a9133bd9df7a77248c843d21663e5f53c70f073c1e68bf114",
    ),
    ApprovedRuntimeFile(
        "encodings.aliases",
        "encodings/__pycache__/aliases.cpython-315.pyc",
        "sha256:0cabd9a680ca3096ad027a0c40b23abbac07990123daa92af89e7ed302260841",
    ),
    ApprovedRuntimeFile(
        "encodings.utf_8",
        "encodings/__pycache__/utf_8.cpython-315.pyc",
        "sha256:8bc72e3187f6ad6329af35469cd574cda825850c51c5df1c93389d36e6056d52",
    ),
    ApprovedRuntimeFile(
        "enum",
        "__pycache__/enum.cpython-315.pyc",
        "sha256:c818a2e5c69594f2de7878f11b0a3ba4739499012ef21d392ddb6b097b8ebb31",
    ),
    ApprovedRuntimeFile(
        "functools",
        "__pycache__/functools.cpython-315.pyc",
        "sha256:e3693012b5c9cc13abf817b04ac0f8efdbec3f51c60bae2d2c65cd7f926bc054",
    ),
    ApprovedRuntimeFile(
        "importlib",
        "importlib/__pycache__/__init__.cpython-315.pyc",
        "sha256:40c5074f3be7318d844c064174570007b13598531ac51b2ca9b86e6f3d7f95ae",
    ),
    ApprovedRuntimeFile(
        "inspect",
        "__pycache__/inspect.cpython-315.pyc",
        "sha256:0195371bc6d16528cbe34cab0871a76ff960119f9af9f20929c6601b38338c42",
    ),
    ApprovedRuntimeFile(
        "json",
        "json/__pycache__/__init__.cpython-315.pyc",
        "sha256:90d1727e0e6fa71c633ea7cfe41ab3d24d928cb805e34905858fc4b048878c04",
    ),
    ApprovedRuntimeFile(
        "json.decoder",
        "json/__pycache__/decoder.cpython-315.pyc",
        "sha256:621b71ae7c76d5823c6f277fef45f22f6e74cb9e49ee507c640a8b1d8986acd2",
    ),
    ApprovedRuntimeFile(
        "json.encoder",
        "json/__pycache__/encoder.cpython-315.pyc",
        "sha256:77a1b79b94c31fe8547f673fb3420c05eb2649e41f21189a02e2e44ab28906b9",
    ),
    ApprovedRuntimeFile(
        "json.scanner",
        "json/__pycache__/scanner.cpython-315.pyc",
        "sha256:a40218ca86ca0cf4d503c8a39bbc25f68f08f5a95f17ea6095cdce382cd35301",
    ),
    ApprovedRuntimeFile(
        "keyword",
        "__pycache__/keyword.cpython-315.pyc",
        "sha256:d6245c4d8d16a5a7f8183d245d19539198f6184b1e5415c4492f5c293c0c2891",
    ),
    ApprovedRuntimeFile(
        "opcode",
        "__pycache__/opcode.cpython-315.pyc",
        "sha256:bdd7505e3c83280797e381188f16cb609bc2786e979499b7d6292a68eb8a9159",
    ),
    ApprovedRuntimeFile(
        "operator",
        "__pycache__/operator.cpython-315.pyc",
        "sha256:a0259bb90ca3122ea8e9a56c0140f92c97a3772b5dda75ed1753394611c415ff",
    ),
    ApprovedRuntimeFile(
        "pathlib",
        "pathlib/__pycache__/__init__.cpython-315.pyc",
        "sha256:d6ebba1214e1aa9ddfa0abf332a995c6849e8036e48d9c6c1f538605a2e5467b",
    ),
    ApprovedRuntimeFile(
        "pathlib._os",
        "pathlib/__pycache__/_os.cpython-315.pyc",
        "sha256:5ebabf7a68dd29e3e5670cea71924e59397b2b5708b6311ed4e0338505b40a6d",
    ),
    ApprovedRuntimeFile(
        "re",
        "re/__pycache__/__init__.cpython-315.pyc",
        "sha256:dd320c392544d960f6379e13fe0c88b02b04d7d72f628f94c92ded0e2f9c461a",
    ),
    ApprovedRuntimeFile(
        "re._casefix",
        "re/__pycache__/_casefix.cpython-315.pyc",
        "sha256:612b989d00d6b0798c30221b18865a2ec503e462241b667dd611e311e9234a84",
    ),
    ApprovedRuntimeFile(
        "re._compiler",
        "re/__pycache__/_compiler.cpython-315.pyc",
        "sha256:b99150dfa2aaf2cfe78539cbe2ee6f3ba6cc4a26c4128cc7cd7f935face2bfb3",
    ),
    ApprovedRuntimeFile(
        "re._constants",
        "re/__pycache__/_constants.cpython-315.pyc",
        "sha256:ceb9bc746a50d2c229694a9e9daaf26b8e584df08625157325ae8dfc95a0f65c",
    ),
    ApprovedRuntimeFile(
        "re._parser",
        "re/__pycache__/_parser.cpython-315.pyc",
        "sha256:f3c7a2000b2d281cdef6ca955fd51438e97d4396138dc8666d96fe0893377ce5",
    ),
    ApprovedRuntimeFile(
        "reprlib",
        "__pycache__/reprlib.cpython-315.pyc",
        "sha256:ec87dbfee548d3f2d8e1c03eff74161bed6894eca3323a4dc9d09d529a39aa47",
    ),
    ApprovedRuntimeFile(
        "token",
        "__pycache__/token.cpython-315.pyc",
        "sha256:54a25f2c6f620d1f89789ab0b0e400bd08831beab3e1e7ad0bd1bd1538a0abc6",
    ),
    ApprovedRuntimeFile(
        "types",
        "__pycache__/types.cpython-315.pyc",
        "sha256:0c03d88346f60f8eef2826c49ccbf622b474f815d497cfec8324542f5993ae2b",
    ),
)

# Homebrew python@3.15 3.15.2 (shared libpython) on Linux aarch64. The RPATH below
# is the exact DT_RPATH of both the executable and libpython, which the bound
# runtime digest and approved libpython digest fix; ld.so searched it in this
# order for every soname before /etc/ld.so.cache.
_BREW = "/home/linuxbrew/.linuxbrew"
_PY315 = _BREW + "/Cellar/python@3.15/3.15.2"
_PY315_BIN = _PY315 + "/bin"
_PY315_LIB = _PY315 + "/lib"
_PY315_STDLIB = _PY315_LIB + "/python3.15"
_PY315_LIBPYTHON = _PY315_LIB + "/libpython3.15.so.1.0"
_PY315_LIBPYTHON_DIGEST = (
    "sha256:38662c936eb9fcc87acb4946e8044e5bd8952e7923403a331fbeb8752faa62b7"
)
_PY315_RPATH = (
    _BREW + "/lib",
    _PY315_LIB,
    _BREW + "/opt/gcc/lib/gcc/current",
    _BREW + "/opt/mpdecimal/lib",
    _BREW + "/opt/openssl@4/lib",
    _BREW + "/opt/ncurses/lib",
    _BREW + "/opt/readline/lib",
    _BREW + "/opt/zlib-ng-compat/lib",
    _BREW + "/opt/sqlite/lib",
    _BREW + "/opt/xz/lib",
    _BREW + "/opt/lz4/lib",
    _BREW + "/opt/zstd/lib",
    _BREW + "/opt/bzip2/lib",
    _BREW + "/opt/expat/lib",
    _BREW + "/opt/libedit/lib",
    _BREW + "/opt/libffi/lib",
)
# The traced runs found libpython in the first RPATH directory; libc.so.6 and
# libm.so.6 were probed in every RPATH directory (ENOENT, or a missing
# directory) and then resolved through /etc/ld.so.cache.
_PY315_RPATH_MISSING_DIRECTORY_BOUNDARY = {
    _BREW + "/opt/gcc/lib/gcc/current": _BREW + "/opt",
}
_PY315_RPATH_CANDIDATES = tuple(
    RuntimeLoaderInput(
        "rpath-candidate",
        f"{directory}/{soname}",
        _PY315_RPATH_MISSING_DIRECTORY_BOUNDARY.get(directory, directory),
        LOADER_INPUT_PIN_ABSENT,
    )
    for directory in _PY315_RPATH
    for soname in ("libc.so.6", "libm.so.6")
)
_PY315_LOADER_INPUTS = (
    RuntimeLoaderInput("ld.so.preload", "/etc/ld.so.preload", "/etc", "pin_absent"),
    RuntimeLoaderInput("ld.so.cache", "/etc/ld.so.cache", "/etc", "held"),
    # PT_INTERP of the executable; opened by the kernel, so absent from strace.
    RuntimeLoaderInput("interpreter", _BREW + "/lib/ld.so", _BREW + "/lib", "held"),
    RuntimeLoaderInput(
        "executable",
        _PY315_BIN + "/python3.15",
        _PY315_BIN,
        "held",
        "sha256:c3c275111ff82b7513b8cd7fc113516ed60995a5d5dd85d8efef3eab86e31045",
    ),
    RuntimeLoaderInput(
        "soname",
        _BREW + "/lib/libpython3.15.so.1.0",
        _BREW + "/lib",
        "held",
        _PY315_LIBPYTHON_DIGEST,
    ),
    RuntimeLoaderInput(
        "soname", "/lib/aarch64-linux-gnu/libc.so.6", "/lib/aarch64-linux-gnu", "held"
    ),
    RuntimeLoaderInput(
        "soname", "/lib/aarch64-linux-gnu/libm.so.6", "/lib/aarch64-linux-gnu", "held"
    ),
    *_PY315_RPATH_CANDIDATES,
    RuntimeLoaderInput(
        "pth", _BREW + "/lib/libpython3.15.so.1.0._pth", _BREW + "/lib", "pin_absent"
    ),
    RuntimeLoaderInput(
        "pth", _PY315_BIN + "/python3.15._pth", _PY315_BIN, "pin_absent"
    ),
    RuntimeLoaderInput(
        "pybuilddir", _PY315_BIN + "/pybuilddir.txt", _PY315_BIN, "pin_absent"
    ),
    RuntimeLoaderInput("pyvenv", _PY315 + "/pyvenv.cfg", _PY315, "pin_absent"),
    RuntimeLoaderInput("pyvenv", _PY315_BIN + "/pyvenv.cfg", _PY315_BIN, "pin_absent"),
    RuntimeLoaderInput(
        "zip", _BREW + "/lib/lib/python315.zip", _BREW + "/lib", "pin_absent"
    ),
    RuntimeLoaderInput(
        "zip", _BREW + "/lib/python315.zip", _BREW + "/lib", "pin_absent"
    ),
    RuntimeLoaderInput(
        "zip", "/home/linuxbrew/lib/python315.zip", "/home/linuxbrew", "pin_absent"
    ),
    RuntimeLoaderInput("zip", "/home/lib/python315.zip", "/home", "pin_absent"),
    RuntimeLoaderInput(
        "zip", _PY315_BIN + "/lib/python315.zip", _PY315_BIN, "pin_absent"
    ),
    RuntimeLoaderInput("zip", _PY315_LIB + "/python315.zip", _PY315_LIB, "pin_absent"),
    RuntimeLoaderInput(
        "zip",
        _BREW + "/Cellar/python@3.15/lib/python315.zip",
        _BREW + "/Cellar/python@3.15",
        "pin_absent",
    ),
    RuntimeLoaderInput(
        "zip", _BREW + "/Cellar/lib/python315.zip", _BREW + "/Cellar", "pin_absent"
    ),
    RuntimeLoaderInput(
        "landmark", _BREW + "/lib/lib/python3.15/os.py", _BREW + "/lib", "pin_absent"
    ),
    RuntimeLoaderInput(
        "landmark", _BREW + "/lib/lib/python3.15/os.pyc", _BREW + "/lib", "pin_absent"
    ),
    RuntimeLoaderInput(
        "landmark", _PY315_BIN + "/lib/python3.15/os.py", _PY315_BIN, "pin_absent"
    ),
    RuntimeLoaderInput(
        "landmark", _PY315_BIN + "/lib/python3.15/os.pyc", _PY315_BIN, "pin_absent"
    ),
    RuntimeLoaderInput(
        "landmark",
        _PY315_STDLIB + "/os.py",
        _PY315_STDLIB,
        "pin",
        "sha256:ccbdcea8e4a40a2dd8b1c205a025e45dcf39c9cd269ddc194d9518640aad70af",
    ),
    RuntimeLoaderInput(
        "landmark", _PY315_STDLIB + "/lib-dynload", _PY315_STDLIB, "held", None, True
    ),
    # TZ=UTC0 makes the C library try this zoneinfo file before the POSIX rule.
    RuntimeLoaderInput(
        "zoneinfo", "/usr/share/zoneinfo/UTC0", "/usr/share/zoneinfo", "pin_absent"
    ),
)

SUPPORTED_RUNTIMES = (
    SupportedRuntime(
        name="homebrew-python-3.15.2-linux-aarch64-shared",
        platform="linux",
        machine="aarch64",
        runtime_executable=_PY315_BIN + "/python3.15",
        runtime_digest=(
            "sha256:c3c275111ff82b7513b8cd7fc113516ed60995a5d5dd85d8efef3eab86e31045"
        ),
        shared_runtime_libraries=((_PY315_LIBPYTHON, _PY315_LIBPYTHON_DIGEST),),
        version="3.15.2 (main, Oct 25 2026, 16:57:51) [GCC 13.3.0]",
        cache_tag="cpython-315",
        stdlib_dir=_PY315_STDLIB,
        startup_modules=_PY315_STARTUP,
        stdlib_closure=_PY315_STDLIB_CLOSURE,
        bytecode=_PY315_BYTECODE,
        native_images=(
            "ld-linux-aarch64.so.1",
            "libc.so.6",
            "libm.so.6",
            "libpython3.15.so.1.0",
            "python3.15",
        ),
        extension_suffixes=(
            ".cpython-315-aarch64-linux-gnu.so",
            ".abi3-aarch64-linux-gnu.so",
            ".abi3.so",
            ".abi3t-aarch64-linux-gnu.so",
            ".abi3t.so",
            ".so",
        ),
        loader_inputs=_PY315_LOADER_INPUTS,
        unbound_reads=("/proc/self/maps", "/proc/sys/vm/overcommit_memory"),
    ),
)

# ---------------------------------------------------------------------------
# Mediated namespace of the bound unit (TEST-CACHE-001 S4d-2b). REVIEWED data,
# separate from the S4b entry above so the S4b runtime identity is unchanged.
#
# Derived from mediated discovery drafts of the ACTUAL bound unit child (the
# execution-subject report and the bound bootstrap, the unit flags, the
# constructed environment, the sealed archive at its virtual key, the owned
# working directory) on Homebrew 3.15.2: track-s4d2/s4d2b-draft-host315-*.
# Discovery itself is always Unknown; these entries are the reviewed result.
# Every S4b loader input keeps its binding: ``pin`` is a sealed file whose
# digest must equal the approved one, ``pin_absent`` and the shadow inputs are
# bound absences, a ``held`` input takes the kind named here (a symbolic link
# is a bound link whose chain must end at a listed image), and ``unbound_reads``
# are the reviewed synthetic absences of the mediation policy. The additions are
# what the loader and getpath consulted beyond the S4b inventory: the link
# chain's targets, the RPATH and prefix directories they stat, and the one
# missing RPATH directory. Stdlib sources and bytecode are served through the
# payload and never opened by the bound child, so they are not namespace keys.
# ---------------------------------------------------------------------------

MEDIATED_NAMESPACE_SCHEMA = "literate-ai/roadmap-unit-mediated-namespace@1"
MEDIATED_NAMESPACE_KINDS = ("file", "image", "directory", "link", "absent")


@dataclass(frozen=True, slots=True)
class MediatedRuntimeNamespace:
    """The reviewed namespace shape of one supported runtime's bound child."""

    runtime: str
    held_kinds: tuple[tuple[str, str], ...]
    additions: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        for path, kind in self.held_kinds + self.additions:
            if kind not in MEDIATED_NAMESPACE_KINDS or not path.startswith("/"):
                raise ValueError(f"invalid mediated namespace entry: {path} {kind}")


_PY315_GCC = _BREW + "/opt/gcc/lib/gcc/current"
MEDIATED_RUNTIME_NAMESPACES = (
    MediatedRuntimeNamespace(
        runtime="homebrew-python-3.15.2-linux-aarch64-shared",
        held_kinds=(
            ("/etc/ld.so.cache", "file"),
            (_BREW + "/lib/ld.so", "link"),
            (_PY315_BIN + "/python3.15", "image"),
            (_BREW + "/lib/libpython3.15.so.1.0", "link"),
            ("/lib/aarch64-linux-gnu/libc.so.6", "image"),
            ("/lib/aarch64-linux-gnu/libm.so.6", "image"),
            (_PY315_STDLIB + "/lib-dynload", "directory"),
        ),
        additions=(
            # The interpreter link chain and the shared library it names.
            ("/lib/ld-linux-aarch64.so.1", "link"),
            ("/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1", "image"),
            (_PY315_LIBPYTHON, "image"),
            # getpath's prefix and stdlib directories.
            (_PY315_STDLIB, "directory"),
            # The RPATH directories the loader stats; one does not exist.
            *(
                (directory, "absent" if directory == _PY315_GCC else "directory")
                for directory in _PY315_RPATH
            ),
        ),
    ),
)


# Reviewed consumer profiles of the mediated bound unit (S4d-3). A consumer's
# held configuration names exactly one profile; nothing from a candidate
# statement selects the profile, its runtime or the expected digests. The
# producer must show that its toolchain target equals the profile target.
MEDIATED_CONSUMER_PROFILE_SCHEMA = "literate-ai/roadmap-mediated-consumer-profile@1"


@dataclass(frozen=True, slots=True)
class MediatedConsumerProfile:
    """One reviewed (runtime, unit, bootstrap, flags, environment) profile."""

    name: str
    runtime: str
    projection_schema: str


MEDIATED_CONSUMER_PROFILES = (
    MediatedConsumerProfile(
        name="roadmap-bound-unit-homebrew-3.15.2-linux-aarch64",
        runtime="homebrew-python-3.15.2-linux-aarch64-shared",
        projection_schema="literate-ai/mediated-input-projection@1",
    ),
)


def mediated_consumer_profile(name: str) -> MediatedConsumerProfile | None:
    matches = [item for item in MEDIATED_CONSUMER_PROFILES if item.name == name]
    return matches[0] if len(matches) == 1 else None


def mediated_consumer_profile_for_runtime(
    runtime: SupportedRuntime,
) -> MediatedConsumerProfile | None:
    matches = [
        item for item in MEDIATED_CONSUMER_PROFILES if item.runtime == runtime.name
    ]
    return matches[0] if len(matches) == 1 else None


def mediated_consumer_profile_document(
    profile: MediatedConsumerProfile, runtime: SupportedRuntime
) -> dict[str, object]:
    """The profile with every fixed input it names, as reviewed contract bytes."""

    return {
        "schema": MEDIATED_CONSUMER_PROFILE_SCHEMA,
        "name": profile.name,
        "runtime": supported_runtime_identity(runtime),
        "unit_contract": roadmap_unit_contract_identity(),
        "bound_contract": roadmap_bound_unit_contract_identity(),
        "flags": list(INTERPRETER_FLAGS),
        "environment": [list(item) for item in BOUND_ENVIRONMENT],
        "startup_archive_modules": [list(item) for item in STARTUP_ARCHIVE_MODULES],
        "projection_schema": profile.projection_schema,
    }


def mediated_runtime_namespace(
    runtime: SupportedRuntime,
) -> MediatedRuntimeNamespace | None:
    matches = [
        item for item in MEDIATED_RUNTIME_NAMESPACES if item.runtime == runtime.name
    ]
    return matches[0] if len(matches) == 1 else None


def mediated_runtime_namespace_document(
    runtime: SupportedRuntime, shape: MediatedRuntimeNamespace
) -> dict[str, object]:
    return {
        "schema": MEDIATED_NAMESPACE_SCHEMA,
        "runtime": supported_runtime_identity(runtime),
        "held_kinds": [list(item) for item in shape.held_kinds],
        "additions": [list(item) for item in shape.additions],
    }


# What this binding does not establish; every item keeps the result Unknown.
RUNTIME_BINDING_NOT_CLAIMED = (
    "the loader-input list is derived from finite traces of PASS runs; it is "
    "evidence of those runs, not proof that no other input is ever consulted",
    "kernel-state reads (unbound_reads) cannot be pinned by any owner",
    "directory listings the import system reads are bound only through the "
    "derived extension and package shadow absences and the exact loaded-module "
    "inventory, not by listing content",
    "refused extension probes in lib-dynload and frozen-module origin stats are "
    "observed and behaviour-neutral on the reviewed PASS path; they are not bound",
    "every binding is temporal (checked, then rechecked), not an exclusion lock; "
    "a change and restore between checks is not detected",
    "boundary resolution through symbolic links is recorded and rechecked, not held",
)

# S1 PythonExecutionSubject residual names (adapters/builders/python.py).
RUNTIME_SUBJECT_RESIDUALS = (
    "bytecode-cache-unobserved",
    "mapped-image-temporal",
    "non-executable-data-mappings",
    "startup-source-swap-restore",
    "transient-loader-activity-between-snapshots",
    "unmapped-native-file-reads",
)
# CLOSED_BY_CONTRACT is defined once, above. REQUIRED_OPEN_RESIDUALS stay
# required for the UNMEDIATED subject and in the S4c production gate; a
# mediated subject closes them (contracts/native_mediation
# MEDIATED_SUBJECT_CLOSURES). Any change to the production gate belongs to its
# owner (development_evidence NATIVE_RESIDUALS_PENDING_REVIEW).
REQUIRED_OPEN_RESIDUALS = (
    "transient-loader-activity-between-snapshots",
    "unmapped-native-file-reads",
)


NATIVE_RESIDUAL_POLICY_SCHEMA = (
    "literate-ai/roadmap-bound-unit-native-residual-policy@1"
)


def native_residual_policy_document() -> dict[str, object]:
    """The residual policy a bound pin was derived under.

    The bound pin folds this identity, so evidence derived under one policy
    (for example before a reviewed S4d closure) never matches a pin derived
    under another.
    """

    return {
        "schema": NATIVE_RESIDUAL_POLICY_SCHEMA,
        "closed_by_contract": sorted(CLOSED_BY_CONTRACT),
        "required_open": sorted(REQUIRED_OPEN_RESIDUALS),
    }


def native_residual_policy_identity() -> str:
    return canonical_identity(native_residual_policy_document()).uri


def open_residuals(residuals) -> tuple[str, ...]:
    """``residuals`` minus ``CLOSED_BY_CONTRACT``; non-empty means Unknown."""

    return tuple(sorted(set(residuals) - CLOSED_BY_CONTRACT))


def runtime_stdlib_files(
    runtime: SupportedRuntime,
) -> tuple[ApprovedRuntimeFile, ...]:
    return runtime.startup_modules + runtime.stdlib_closure + runtime.bytecode


def runtime_shadow_inputs(runtime: SupportedRuntime) -> tuple[RuntimeLoaderInput, ...]:
    """Absent candidates that would shadow an approved module's source file.

    For ``P/__init__.py`` every ``P/__init__<extension suffix>``; for ``X.py``
    every ``X<extension suffix>`` and the package directory ``X``. The import
    system prefers each of these to the approved source.
    """

    inputs = []
    for item in runtime.startup_modules + runtime.stdlib_closure:
        stem = item.relative_path.removesuffix(".py")
        candidates = [stem + suffix for suffix in runtime.extension_suffixes]
        if not stem.endswith("/__init__"):
            candidates.append(stem)
        inputs.extend(
            RuntimeLoaderInput(
                "shadow",
                f"{runtime.stdlib_dir}/{candidate}",
                runtime.stdlib_dir,
                LOADER_INPUT_PIN_ABSENT,
            )
            for candidate in candidates
        )
    return tuple(inputs)


def runtime_loader_inputs(runtime: SupportedRuntime) -> tuple[RuntimeLoaderInput, ...]:
    return runtime.loader_inputs + runtime_shadow_inputs(runtime)


def supported_runtime_document(runtime: SupportedRuntime) -> dict[str, object]:
    def files(items):
        return [[item.module, item.relative_path, item.digest] for item in items]

    return {
        "schema": SUPPORTED_RUNTIME_SCHEMA,
        "name": runtime.name,
        "platform": runtime.platform,
        "machine": runtime.machine,
        "runtime_executable": runtime.runtime_executable,
        "runtime_digest": runtime.runtime_digest,
        "shared_runtime_libraries": [
            list(item) for item in runtime.shared_runtime_libraries
        ],
        "version": runtime.version,
        "cache_tag": runtime.cache_tag,
        "stdlib_dir": runtime.stdlib_dir,
        "startup_modules": files(runtime.startup_modules),
        "stdlib_closure": files(runtime.stdlib_closure),
        "bytecode": files(runtime.bytecode),
        "native_images": list(runtime.native_images),
        "extension_suffixes": list(runtime.extension_suffixes),
        "loader_inputs": [item.to_dict() for item in runtime_loader_inputs(runtime)],
        "unbound_reads": list(runtime.unbound_reads),
        "not_claimed": list(RUNTIME_BINDING_NOT_CLAIMED),
        "closed_by_contract": sorted(CLOSED_BY_CONTRACT),
    }


def supported_runtime_identity(runtime: SupportedRuntime) -> str:
    return canonical_identity(supported_runtime_document(runtime)).uri

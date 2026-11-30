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
        "sha256:dd07a455c9383a562fb108ce31b1f3ce1da701a3c117dc5992bcb44e4f862994",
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

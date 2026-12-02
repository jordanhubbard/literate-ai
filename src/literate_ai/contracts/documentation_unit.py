"""Reviewed contract for the fresh-only documentation-graph unit (ADR 0081).

This file is a REVIEWED record, not an analyzer. It names the exact approved
bytes of the unit modules and of the child bootstrap, the execution shape it
shares with the roadmap unit (ADR 0077), the read port and the APIs reviewed on
the PASS path. A module or bootstrap whose bytes differ from these digests is
Unknown. Nothing here qualifies an edited module automatically.

The unit runs FRESH ONLY. Its outcome is an observation compared with the
canonical in-package gate. It authorizes no coverage, marker, record, trust,
signing, skip or reuse decision, and no bound or mediated execution: those need
the separately reviewed generalization of the S4 owners (ADR 0081 slice 3).
"""

from __future__ import annotations

from .identity import canonical_identity
from .roadmap_unit import (
    APPROVED_UNIT_MODULES as _ROADMAP_UNIT_MODULES,
)
from .roadmap_unit import (
    CONSTRUCTED_ENVIRONMENT,
    EXPECTED_RUNTIME_FLAGS,
    INTERPRETER_FLAGS,
    SUPPORTED_PLATFORM,
    ApprovedUnitModule,
)

DOCUMENTATION_UNIT_CONTRACT_SCHEMA = "literate-ai/documentation-graph-unit-contract@1"

# Registration order is dependency order. The two roadmap modules are the SAME
# approved bytes and digests as the roadmap unit's; this contract never
# re-approves them.
APPROVED_DOCUMENTATION_UNIT_MODULES = (
    _ROADMAP_UNIT_MODULES[0],
    _ROADMAP_UNIT_MODULES[1],
    ApprovedUnitModule(
        "literate_ai.application.documentation_graph",
        "application/documentation_graph.py",
        "sha256:841b1f259bcdc507012186f0759a0a93d6282452b6a3072db1e18e215b15efc4",
    ),
)

# sha256 of the UTF-8 bytes of ``DOCUMENTATION_UNIT_BOOTSTRAP`` in
# ``literate_ai.adapters.documentation_unit``.
APPROVED_DOCUMENTATION_BOOTSTRAP_DIGEST = (
    "sha256:0de9309f54caf6ee6fdf31c6330f4a87adce01e285434b02de75ef73304b4f56"
)

UNIT_ENTRY = "literate_ai.application.documentation_graph:validate_documentation_bytes"
SPLIT_PORT = "literate_ai.application.documentation_graph:restricted_split"
FORBIDDEN_PARENT_PACKAGES = ("literate_ai", "literate_ai.application")

# Run 1 asks for every link resolution at once; run 2 is the full run. One
# more run covers a resolution the request pass could not predict.
MAXIMUM_DOCUMENTATION_CHILD_RUNS = 4

# The read port. The parent answers from what it already holds; the child
# opens nothing.
READ_PORT = (
    "documents: bytes of each pinned documentation-root Markdown file, in the "
    "canonical documentation_files order",
    "asset paths: names of each pinned non-Markdown documentation-root file "
    "(no bytes; the parent attaches identities from its pinned bytes)",
    "agent skill: pinned bytes and the parent-resolved project-relative path",
    "resolutions: one LinkTarget per (source, destination), computed by the "
    "canonical resolve_link_target and re-observed at close",
)

# Reviewed against the exact approved bytes above, PASS path only.
ALLOWED_PASS_PATH_APIS = (
    "re.compile, re.match, re.Pattern.match/search/finditer/sub, "
    "re.Match.group/groups/span/start",
    "html.unescape (pure Python; html.entities table)",
    "posixpath.normpath, posixpath.join, posixpath.dirname",
    "collections.deque (append, extend, popleft)",
    "dataclasses.dataclass (frozen=True, slots=True, string annotations)",
    "collections.abc.Mapping, collections.abc.Callable (annotations only)",
    "bytes.decode('utf-8')",
    "str methods: splitlines, strip, lstrip, rstrip, find, rfind, split, "
    "startswith, endswith, lower, casefold, replace, join, slicing",
    "container methods: dict.get, dict.items, set.add, set.update, "
    "list.append, frozenset",
    "builtins: len, enumerate, sorted, any, all, tuple, list, dict, set, type, str",
    "the roadmap dependency rules (already approved for the roadmap unit)",
    "the injected split and resolve ports (the only path and URL semantics)",
)

PASS_PATH_ASSUMPTIONS = (
    "no file, environment, clock, randomness or process access by unit code",
    "all project data comes from the read port",
    "set iteration feeds only order-independent aggregation or sorted output",
    "the restricted split refuses every destination outside its reviewed "
    "subset (printable ASCII without %, [ or ]); a refusal is Unknown",
)

NOT_CLAIMED = (
    "reuse, coverage, markers, records, keys, signing, trust or SKIP",
    "bound same-child or mediated execution (ADR 0081 slice 3)",
    "held custody of link-target metadata: resolutions are pathname "
    "observations re-observed at close, not held capabilities",
    "the canonical documentation_files enumeration itself, which is an "
    "unheld pathname walk; held listings recheck its result",
    "the stdlib closure, native images and loader inputs (as ADR 0077)",
    "parity on any platform other than Linux",
)


def documentation_unit_contract_document() -> dict[str, object]:
    return {
        "schema": DOCUMENTATION_UNIT_CONTRACT_SCHEMA,
        "modules": [
            {"name": item.name, "path": item.relative_path, "digest": item.digest}
            for item in APPROVED_DOCUMENTATION_UNIT_MODULES
        ],
        "bootstrap_digest": APPROVED_DOCUMENTATION_BOOTSTRAP_DIGEST,
        "entry": UNIT_ENTRY,
        "split_port": SPLIT_PORT,
        "platform": SUPPORTED_PLATFORM,
        "interpreter_flags": list(INTERPRETER_FLAGS),
        "environment": [list(item) for item in CONSTRUCTED_ENVIRONMENT],
        "runtime_flags": [list(item) for item in EXPECTED_RUNTIME_FLAGS],
        "extension_modules_refused": True,
        "forbidden_parent_packages": list(FORBIDDEN_PARENT_PACKAGES),
        "maximum_child_runs": MAXIMUM_DOCUMENTATION_CHILD_RUNS,
        "read_port": list(READ_PORT),
        "pass_path_apis": list(ALLOWED_PASS_PATH_APIS),
        "pass_path_assumptions": list(PASS_PATH_ASSUMPTIONS),
        "not_claimed": list(NOT_CLAIMED),
    }


def documentation_unit_contract_identity() -> str:
    return canonical_identity(documentation_unit_contract_document()).uri


# --- Native mediation (ADR 0081; inactive) ------------------------------------
#
# The MEDIATED bound form of the same unit: the same approved unit modules,
# served with every stdlib module from pinned custody to a child run under the
# roadmap unit's reviewed native-input mediation (ADR 0079: one
# MediationAuthority, the reviewed runtime namespace, the zero-child input
# projection and the live witness). The fresh contract above is unchanged.

# sha256 of the UTF-8 bytes of ``DOCUMENTATION_BOUND_UNIT_BOOTSTRAP`` in
# ``literate_ai.adapters.documentation_mediated_unit``.
APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST = (
    "sha256:6b5168820e953e4fd5fe44cf20b1b29c4290e6685b3a323309f4402a4652a6d7"
)
# One served stdlib module per missed import, as for the bound roadmap unit,
# plus the request run and the full run.
MAXIMUM_DOCUMENTATION_BOUND_CHILD_RUNS = 96
DOCUMENTATION_RUNTIME_RESIDUAL = "documentation-unit-runtime-not-mediated"
DOCUMENTATION_LINK_TARGET_RESIDUAL = "documentation-link-target-metadata-unheld"
DOCUMENTATION_MEDIATED_CONTRACT_SCHEMA = (
    "literate-ai/documentation-graph-mediated-unit-contract@1"
)
MEDIATED_READ_PORT = (
    "documents, asset names and the agent skill: as the fresh read port, from "
    "the observation's held closure",
    "stdlib: every module the child names as missed, pinned (or pinned absent) "
    "below the selected runtime's stdlib directory and served as bytes",
    "resolutions: one LinkTarget per (source, destination), derived from HELD "
    "directory listings of the same closure and cross-checked with the "
    "canonical resolve_link_target; a walk outside held custody keeps "
    "documentation-link-target-metadata-unheld open",
)
MEDIATED_NOT_CLAIMED = (
    "reuse, coverage, markers, keys, signing, trust or SKIP by itself",
    "the canonical documentation_files enumeration, an unheld pathname walk "
    "whose result the held listings recheck",
    "a resolution outside held custody (its residual stays open)",
    "any platform or runtime other than a reviewed mediated profile",
)


def documentation_mediated_unit_contract_document() -> dict[str, object]:
    return {
        "schema": DOCUMENTATION_MEDIATED_CONTRACT_SCHEMA,
        "fresh_contract": documentation_unit_contract_identity(),
        "bound_bootstrap_digest": APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST,
        "maximum_child_runs": MAXIMUM_DOCUMENTATION_BOUND_CHILD_RUNS,
        "mediation": "roadmap-unit native-input mediation (ADR 0079), same owners",
        "read_port": list(MEDIATED_READ_PORT),
        "residuals_removed_when_mediated": [DOCUMENTATION_RUNTIME_RESIDUAL],
        "residuals_removed_when_held": [DOCUMENTATION_LINK_TARGET_RESIDUAL],
        "not_claimed": list(MEDIATED_NOT_CLAIMED),
    }


def documentation_mediated_unit_contract_identity() -> str:
    return canonical_identity(documentation_mediated_unit_contract_document()).uri


__all__ = [
    "APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST",
    "DOCUMENTATION_LINK_TARGET_RESIDUAL",
    "DOCUMENTATION_RUNTIME_RESIDUAL",
    "MAXIMUM_DOCUMENTATION_BOUND_CHILD_RUNS",
    "documentation_mediated_unit_contract_document",
    "documentation_mediated_unit_contract_identity",
    "APPROVED_DOCUMENTATION_BOOTSTRAP_DIGEST",
    "APPROVED_DOCUMENTATION_UNIT_MODULES",
    "MAXIMUM_DOCUMENTATION_CHILD_RUNS",
    "documentation_unit_contract_document",
    "documentation_unit_contract_identity",
]

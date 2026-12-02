"""Exact contracts of the documentation-authority composition (ADR 0081).

This file is a REVIEW RECORD, not an analyzer. It names:

* ``C_D``: the documentation-graph consumer contract (participant ``P_D``);
* ``C_C``: the composition contract (``P_C`` over ``P_R`` and ``P_D``), with its
  own execution, input and trusted-computing-base contract;
* the stamp-catalog currentness contract that lets an unchanged ``P_D`` be
  decided without opening, reading or listing any of its inputs;
* the composition profile ``documentation-authority@1`` and the per-contract
  signer scope requirement.

Everything here is INACTIVE. ``REVIEWED_COMPOSITION_PROFILES``,
``REVIEWED_PARTICIPANT_CONTRACTS`` and the external TCB approvals
(``documentation_composition_approval.REVIEWED_TCB_APPROVALS``) are empty,
so no route engages, no participant shape is accepted by the production owner,
no composition is accepted and no signer is issued. Populating them requires
the exact source and counter review ADR 0081 names. Nothing here grants a key,
trust, SKIP, signing or release acceptance.
"""

from __future__ import annotations

from .documentation_unit import (
    documentation_mediated_unit_contract_identity,
    documentation_unit_contract_identity,
)
from .identity import canonical_identity
from .mediated_consumer_closure import documentation_consumer_policy_identity
from .roadmap_unit import SUPPORTED_PLATFORM, roadmap_bound_unit_contract_identity

COMPOSITION_PROFILE = "documentation-authority@1"
# EMPTY: no composition profile is reviewed, so the documentation-review route
# is canonical for every purpose and every configuration.
REVIEWED_COMPOSITION_PROFILES: frozenset[str] = frozenset()
# Every composition profile name a configuration may NAME (schema validation).
# Naming a defined profile grants nothing; only a REVIEWED one routes.
DEFINED_COMPOSITION_PROFILES: frozenset[str] = frozenset({COMPOSITION_PROFILE})

ROADMAP_COORDINATE = "roadmap-dependencies"
DOCUMENTATION_COORDINATE = "documentation-graph"
COMPOSITION_COORDINATE = "documentation-authority"

# --- Stamp-catalog currentness (P_D selection) ------------------------------

STAMP_CATALOG_SCHEMA = "literate-ai/documentation-stamp-catalog@1"
# A full stamp whose mtime or ctime is within this margin of the capture start
# is "racy": a later write inside the same filesystem timestamp tick could
# leave it equal. A catalog with any racy entry is never usable.
STAMP_RACY_MARGIN_NS = 2_000_000_000
# Roles and the fields each compares. ``full`` entries are the bytes the unit
# read and the directories whose listings it held; ``identity`` entries are
# path components and link targets, whose resolution depends only on their
# existence, type and identity; ``absent`` is an ENOENT under a stamped parent.
STAMP_ROLES = {
    "content": ("kind", "device", "inode", "mode", "size", "mtime_ns", "ctime_ns"),
    "listing": ("kind", "device", "inode", "mode", "size", "mtime_ns", "ctime_ns"),
    "definition": ("kind", "device", "inode", "mode", "size", "mtime_ns", "ctime_ns"),
    "unit": ("kind", "device", "inode", "mode", "size", "mtime_ns", "ctime_ns"),
    "component": ("kind", "device", "inode"),
    "target": ("kind", "device", "inode"),
    "runtime": ("kind", "device", "inode", "size", "mtime_ns", "ctime_ns"),
}
FULL_STAMP_ROLES = frozenset({"content", "listing", "definition", "unit"})
# Every role that compares a timestamp is subject to the racy margin; the
# runtime role compares size, mtime and ctime, so it is racy-checked too.
STAMP_RACY_ROLES = FULL_STAMP_ROLES | {"runtime"}
STAMP_ANCHORS = ("project", "unit", "runtime")
# Stamp ELIGIBILITY (Codex source condition 1). Equal stamps imply unchanged
# bytes only on a LOCAL, block-device-backed filesystem whose in-kernel inode
# is the authority for stat (no attribute cache), whose ctime is set by the
# kernel on every data, metadata and directory-entry change, and whose
# timestamp granularity is at most 1 s (ext4 with 128-byte inodes stores whole
# seconds; larger ext4 inodes and xfs store nanoseconds taken from the coarse
# kernel clock). The 2 s racy margin is set against exactly that bound.
# Anything else is INELIGIBLE and the participant RUNs:
# * every other type, including network (nfs, cifs, 9p), FUSE (fuse.*),
#   overlay, squashfs, tmpfs and btrfs;
# * any anonymous device (major 0), whose number a later mount can reuse;
# * a device the mount table names with two types, or does not name;
# * a host without a readable Linux mount table.
STAMP_ELIGIBLE_FILESYSTEMS = ("ext4", "xfs")
STAMP_MOUNT_TABLE = "/proc/self/mountinfo"

STAMP_CURRENTNESS_CONTRACT = (
    "capture: inside the observer's ONE capability lifetime, after the final "
    "held-closure recheck and the resolution re-observation, every coordinate "
    "the unit consumed is stamped with a no-follow lstat (no open, read or "
    "listing); the held closure is then rechecked again, so the stamps lie "
    "between two successful rechecks of the exact pinned bytes",
    "coordinates: every pinned documentation file and the agent skill "
    "(content); every held documentation directory (listing); both candidate "
    "project-definition paths (definition, present or absent); every ancestor "
    "component of each (component); every local link target and the lexical "
    "configured path of each resolution, with ancestors (target); the approved "
    "unit module files under the package anchor (unit); the interpreter "
    "executable (runtime)",
    "verification: lstat of exactly the catalogued coordinates, comparing the "
    "role's fields; any difference, absence change, anchor change or racy "
    "entry is NOT current; it opens, reads and lists nothing",
    "a ctime cannot be set by an unprivileged writer; resetting the wall "
    "clock or a privileged raw-device write is a stated residual",
    "eligibility: at capture every stamped device must be a non-anonymous "
    "block device that the mount table names once, with a type in "
    "STAMP_ELIGIBLE_FILESYSTEMS; the device-to-type map is part of the "
    "catalog; verification refuses a catalog naming any other type or a "
    "stamped device the map omits, and every stamp compares the device; a "
    "different filesystem later mounted on the SAME block device number is a "
    "stated residual",
    "racy: every role that compares a timestamp (STAMP_RACY_ROLES, the runtime "
    "role included) is racy within the margin; a racy catalog is unusable",
    "binding: a catalog decides nothing by itself; it is reached only as the "
    "signed manifests object of the exact P_D pin's verified evidence graph, "
    "and a raw or self-hashed catalog is never a SKIP",
)

# --- C_D: the documentation-graph consumer contract -------------------------

DOCUMENTATION_CONSUMER_SCHEMA = "literate-ai/documentation-graph-consumer@1"


def documentation_consumer_contract_document() -> dict[str, object]:
    return {
        "schema": DOCUMENTATION_CONSUMER_SCHEMA,
        "unit_contract": documentation_unit_contract_identity(),
        # The natively mediated form and the reviewed zero-child consumer
        # closure table (ADR 0081): a change to either invalidates every P_D.
        "mediated_unit_contract": documentation_mediated_unit_contract_identity(),
        "consumer_policy": documentation_consumer_policy_identity(),
        "coordinate": DOCUMENTATION_COORDINATE,
        "pipeline": [DOCUMENTATION_COORDINATE],
        "pin_kind": "documentation-authority",
        "platform": SUPPORTED_PLATFORM,
        "inputs": [
            "every documentation-root file (bytes) in the canonical "
            "documentation_files order",
            "every documentation directory listing, held",
            "the agent skill (bytes)",
            "link-target metadata of every local resolution",
            "project-definition facts: documentation roots, agent skill, "
            "documentation limits, framework_directory",
            "unit bytes, bootstrap, runtime target and consumer profile",
        ],
        "outcome": "the original validated typed graph result (PASS) or the "
        "unit's own DocumentationError code and message (FAIL); never a "
        "caller-supplied PASS or authority marker",
        "currentness": {
            "schema": STAMP_CATALOG_SCHEMA,
            "racy_margin_ns": STAMP_RACY_MARGIN_NS,
            "roles": {name: list(fields) for name, fields in STAMP_ROLES.items()},
            "racy_roles": sorted(STAMP_RACY_ROLES),
            "eligible_filesystems": list(STAMP_ELIGIBLE_FILESYSTEMS),
            "mount_table": STAMP_MOUNT_TABLE,
            "anchors": list(STAMP_ANCHORS),
            "contract": list(STAMP_CURRENTNESS_CONTRACT),
        },
        "residuals_kept": [
            "an unmediated subject keeps documentation-unit-runtime-not-mediated "
            "and every native residual",
            "an unheld link target keeps documentation-link-target-metadata-unheld",
            "kernel-provided-inputs without the live-witness attestation",
            "consumer-subject-not-observed outside a reviewed documentation "
            "consumer-input closure profile",
            "native-residual-policy-mismatch",
            "the key-purpose gate",
        ],
    }


def documentation_consumer_contract_identity() -> str:
    return canonical_identity(documentation_consumer_contract_document()).uri


# --- C_C: the composition contract ------------------------------------------

COMPOSITION_CONTRACT_SCHEMA = "literate-ai/documentation-authority-composition@1"
COMPOSITION_ENTRY = (
    "literate_ai.adapters.documentation_composition:compose_participant_outcomes"
)
# The in-process TCB C_C executes: the module that holds the entry and the
# typed outcome and scope owners it calls. Its approval is NOT recorded in any
# TCB module (that would make the approved digest self-referential): it is an
# EXTERNAL reviewed artifact in ``documentation_composition_approval``, bound
# to the exact current bytes of these modules. That set is EMPTY.
COMPOSITION_TCB_MODULES = (
    "literate_ai.adapters.documentation_composition",
    "literate_ai.contracts.documentation_composition",
    "literate_ai.contracts.identity",
)
COMPOSITION_SHARED_COORDINATES = (
    "framework-release-policy",
    "goal-manifest",
    "selected-queues",
    "project-definition",
)
COMPOSITION_RESIDUALS = (
    "composition-participant-residual",
    "composition-participant-not-current",
    "composition-snapshot-mismatch",
    "composition-contract-unreviewed",
)


def composition_contract_document() -> dict[str, object]:
    return {
        "schema": COMPOSITION_CONTRACT_SCHEMA,
        "coordinate": COMPOSITION_COORDINATE,
        "pipeline": [COMPOSITION_COORDINATE],
        "participants": [
            {
                "coordinate": ROADMAP_COORDINATE,
                "unit_contract": roadmap_bound_unit_contract_identity(),
            },
            {
                "coordinate": DOCUMENTATION_COORDINATE,
                "consumer_contract": documentation_consumer_contract_identity(),
            },
        ],
        "edges": [
            [COMPOSITION_COORDINATE, ROADMAP_COORDINATE],
            [COMPOSITION_COORDINATE, DOCUMENTATION_COORDINATE],
        ],
        "shared_coordinates": list(COMPOSITION_SHARED_COORDINATES),
        "shared_snapshot": "each participant's outcome names every project "
        "input coordinate it pinned (the held closure labels roadmap:, "
        "layout: and documentation:, normalised to the relative path) with its "
        "content identity; every coordinate BOTH name must be equal, else "
        "composition-snapshot-mismatch; the named shared coordinates are the "
        "ones expected in that intersection",
        "execution": {
            "kind": "in-process",
            "entry": COMPOSITION_ENTRY,
            "tcb_modules": list(COMPOSITION_TCB_MODULES),
            "reads": "no project file; no environment, clock or randomness",
        },
        "inputs": [
            "the owner-issued typed participant outcome of THIS operation for "
            "each participant (issued by the operation's resource scope)",
            "each participant's binding: coordinate, consumer contract, pin "
            "identity and shared-coordinate digests",
        ],
        "never_inputs": [
            "a caller-supplied PASS or status",
            "a cached authority marker",
            "stored composition evidence as a participant outcome",
        ],
        "acceptance": "only at the final linearization point, after the "
        "operation scope rechecks both participants' ORIGINAL capabilities, "
        "every shared input and the composition inputs; a deadline check is "
        "last",
        "publication": "only after the pre-publication boundary refuses a "
        "mixed composition (different snapshots of a shared coordinate, a "
        "participant outcome from another operation, or a pin this operation "
        "did not derive) and a recheck of every held capability succeeds; a "
        "published record is an exact-pin history, never an acceptance",
        "residuals": list(COMPOSITION_RESIDUALS),
    }


def composition_contract_identity() -> str:
    return canonical_identity(composition_contract_document()).uri


# --- Per-contract signer scope ----------------------------------------------

# EMPTY: no C_D or C_C signer instance is reviewed. C_R keeps its existing,
# separately reviewed signer path and identities unchanged.
REVIEWED_PARTICIPANT_CONTRACTS: frozenset[str] = frozenset()
REFUSED_SIGNER_SUBJECTS = ("PlatformRun", "EvidenceMatrix", "release")


def participant_signer_scope_document(
    contract_identity: str, *, repository: str, target: str, store_id: str
) -> dict[str, object]:
    """The exact scope ONE purpose-bound signer instance would be bound to.

    One instance per reviewed contract identity: the workflow of the scope IS
    the consumer contract identity, so a signer issued for ``C_R`` can never
    sign a ``C_D`` or ``C_C`` run (the existing signer refuses any other
    workflow), and an old key document is never reinterpreted.
    """

    for name, value in (
        ("contract_identity", contract_identity),
        ("repository", repository),
        ("target", target),
        ("store_id", store_id),
    ):
        if type(value) is not str or not value:
            raise ValueError(f"signer scope {name} must be a non-empty string")
    return {
        "schema": "literate-ai/participant-signer-scope@1",
        "workflow": contract_identity,
        "repository": repository,
        "target": target,
        "store_id": store_id,
        "refused_subjects": list(REFUSED_SIGNER_SUBJECTS),
        "reviewed": contract_identity in REVIEWED_PARTICIPANT_CONTRACTS,
    }


NOT_CLAIMED = (
    "reuse, SKIP, signing, trust, keys or configuration activation",
    "production evidence: none exists without a legitimate operator configuration",
    "held custody of link-target metadata between operations (stamped by "
    "lstat, not held)",
    "runtime and stdlib currentness beyond the interpreter executable stamp; "
    "the per-participant native residuals stay",
    "all-or-nothing publication (no transaction is proposed)",
)


__all__ = [
    "COMPOSITION_CONTRACT_SCHEMA",
    "COMPOSITION_COORDINATE",
    "COMPOSITION_ENTRY",
    "COMPOSITION_PROFILE",
    "DEFINED_COMPOSITION_PROFILES",
    "COMPOSITION_RESIDUALS",
    "COMPOSITION_SHARED_COORDINATES",
    "COMPOSITION_TCB_MODULES",
    "DOCUMENTATION_CONSUMER_SCHEMA",
    "DOCUMENTATION_COORDINATE",
    "FULL_STAMP_ROLES",
    "NOT_CLAIMED",
    "REFUSED_SIGNER_SUBJECTS",
    "REVIEWED_COMPOSITION_PROFILES",
    "REVIEWED_PARTICIPANT_CONTRACTS",
    "ROADMAP_COORDINATE",
    "STAMP_ANCHORS",
    "STAMP_CATALOG_SCHEMA",
    "STAMP_CURRENTNESS_CONTRACT",
    "STAMP_ELIGIBLE_FILESYSTEMS",
    "STAMP_MOUNT_TABLE",
    "STAMP_RACY_MARGIN_NS",
    "STAMP_RACY_ROLES",
    "STAMP_ROLES",
    "composition_contract_document",
    "composition_contract_identity",
    "documentation_consumer_contract_document",
    "documentation_consumer_contract_identity",
    "participant_signer_scope_document",
]

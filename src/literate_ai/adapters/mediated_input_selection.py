"""Zero-child current-input selection for the mediated bound unit (S4d-3b).

An S4c consumer ``observe`` that never runs the unit and never starts a
process. It derives every input it can from its own bound facts:
- the reviewed profile, named by the operator's held configuration;
- the held runtime digests and the target T;
- the project observation;
- the unit, startup and stdlib closures;
- the sealed archive;
- the mediated namespace;
- the zero-child projection P and the consumer contract C.

It then treats every candidate byte as an UNTRUSTED, bounded hint:
- the selection hint maps K to (pin, plan);
- the existing S4c index entry and its R/B/M/S objects follow.
It replays exactly the producer's typed data and stdlib coordinates, rebuilds
M, R and B itself with the producer's own constructions, and requires byte
equality and an exactly equal reconstructed pin.

S, the producer's observed outputs, is never observed here. Only its identity
is folded into the pin; S is authenticated only by the unchanged S4c
``verify_retained_evidence_graph``. The documents carry the residual
``consumer-subject-not-observed``, so the production gate always misses.

A missing or invalid hint raises ``DevelopmentEvidenceUnknown``, which the
existing S4c ``_decide_once`` turns into RUN. No placeholder pin or document
is ever produced.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path

from literate_ai.adapters import native_mediation as mediation
from literate_ai.adapters.development_evidence import (
    BoundUnitDocuments,
    DevelopmentEvidenceDeadline,
    DevelopmentEvidenceUnknown,
    issue_consumer_subject_closure,
)
from literate_ai.adapters.development_evidence_store import (
    MAXIMUM_SELECTION_HINT_BYTES,
    SELECTION_HINT_DIRECTORY,
)
from literate_ai.contracts.identity import (
    ContentIdentity,
    canonical_identity,
    canonical_json_bytes,
)

SELECTION_HINT_SCHEMA = "literate-ai/mediated-selection-hint@1"
SELECTION_KEY_SCHEMA = "literate-ai/mediated-selection-key@1"
CONSUMER_SUBJECT_RESIDUAL = "consumer-subject-not-observed"
SELECTION_DIRECTORY = SELECTION_HINT_DIRECTORY
MAXIMUM_HINT_BYTES = MAXIMUM_SELECTION_HINT_BYTES
MAXIMUM_SUBJECT_BYTES = 1024 * 1024
MAXIMUM_MANIFEST_BYTES = 4 * 1024 * 1024
MAXIMUM_DOCUMENT_BYTES = 1024 * 1024
MAXIMUM_JSON_DEPTH = 16
MAXIMUM_JSON_NODES = 200_000
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")
_SEGMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MANIFEST_KEYS = frozenset(
    {
        "schema",
        "data",
        "units",
        "stdlib",
        "startup",
        "startup_archive",
        "loader_inputs",
        "mediated_namespace",
    }
)
_CLOSURE_KEYS = frozenset({"schema", "identity", "file_count", "total_bytes", "inputs"})


def _unknown(reason: str) -> DevelopmentEvidenceUnknown:
    return DevelopmentEvidenceUnknown(f"mediated_selection:{reason}")


# ---------------------------------------------------------------------------
# Bounded decoding (before json.loads allocates anything)
# ---------------------------------------------------------------------------


def _no_duplicates(items):
    result = {}
    for key, value in items:
        if key in result:
            raise _unknown("json_duplicate_key")
        result[key] = value
    return result


def bounded_json(
    raw: object,
    *,
    maximum_bytes: int,
    maximum_depth: int = MAXIMUM_JSON_DEPTH,
    maximum_nodes: int = MAXIMUM_JSON_NODES,
):
    """Decode untrusted JSON only after a streaming shape prescan.

    The prescan walks the bytes once, outside strings, counting container
    depth and value/member separators. It refuses before ``json.loads``
    allocates any object or list when a limit is exceeded. Duplicate keys,
    NaN/Infinity and non-UTF-8 are refused.
    """

    if type(raw) is not bytes or not 1 <= len(raw) <= maximum_bytes:
        raise _unknown("json_size")
    depth = nodes = 0
    in_string = escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
            nodes += 1
        elif byte in (0x5B, 0x7B):
            depth += 1
            nodes += 1
            if depth > maximum_depth:
                raise _unknown("json_depth")
        elif byte in (0x5D, 0x7D):
            depth -= 1
            if depth < 0:
                raise _unknown("json_shape")
        elif byte in (0x2C, 0x3A):
            nodes += 1
        if nodes > maximum_nodes:
            raise _unknown("json_nodes")
    if in_string or depth != 0:
        raise _unknown("json_shape")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=lambda _value: (_ for _ in ()).throw(
                _unknown("json_constant")
            ),
        )
    except DevelopmentEvidenceUnknown:
        raise
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise _unknown("json_invalid") from exc


# ---------------------------------------------------------------------------
# Typed coordinates
# ---------------------------------------------------------------------------


def _coordinate(value: str) -> str:
    """A relative POSIX project coordinate; never absolute, parent or empty."""

    if (
        not value
        or len(value.encode("utf-8")) > 4096
        or not value.isascii()
        or not value.isprintable()
        or value.startswith("/")
        or "\\" in value
        or any(part in {"", ".", ".."} for part in value.split("/"))
    ):
        raise _unknown("coordinate_unsafe")
    return value


def _stdlib_member(value: str) -> str:
    """``a/b/__init__.py`` or ``a/b.py`` with identifier segments only."""

    if not value.endswith(".py") or len(value) > 1024:
        raise _unknown("stdlib_member_unsafe")
    parts = value[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or any(not _SEGMENT.fullmatch(part) for part in parts):
        raise _unknown("stdlib_member_unsafe")
    return value


def data_label_path(label: str, *, root: Path, shape: str) -> Path:
    """The ONE path a data-closure label may name; anything else is refused."""

    if label == "layout:litai" and shape == "root":
        return root / "litai"
    if label == "layout:literate.project.json" and shape == "contained":
        return root / "literate.project.json"
    if label.startswith("roadmap:"):
        return root / _coordinate(label.removeprefix("roadmap:"))
    raise _unknown("data_label_unreviewed")


def stdlib_label_path(label: str, *, stdlib_dir: Path) -> Path:
    if not label.startswith("stdlib:"):
        raise _unknown("stdlib_label_unreviewed")
    return stdlib_dir / _stdlib_member(label.removeprefix("stdlib:"))


_MAXIMUM_LABEL_BYTES = 1024


def _label(value: object, seen: set[str]) -> str:
    if (
        type(value) is not str
        or not value
        or len(value.encode("utf-8", "surrogatepass")) > _MAXIMUM_LABEL_BYTES
        or value in seen
    ):
        raise _unknown("closure_label")
    seen.add(value)
    return value


def _closure_hint(
    value: object,
    *,
    maximum_files: int,
    maximum_file: int,
    total: int,
    label_path: Callable[[str], Path],
    boundary: Path,
):
    """COMPLETE preflight of one untrusted closure document; no read at all.

    Exactly the owner's ``PinnedInputClosure.to_dict`` shape: the key set
    (``absences`` present only when non-empty), the schema, strict-int
    ``file_count`` and ``total_bytes`` equal to the actual inputs, entries in
    the owner's label order, every label a non-empty string of at most 1024
    bytes that is unique and maps (``label_path``) to exactly one path below
    ``boundary``, each entry's byte bound, each absence's ``missing_components``
    within its path's depth, and the closure ``identity`` rebuilt from the
    owner's identity document. Returns (inputs, absences) with their paths.
    """

    if type(value) is not dict:
        raise _unknown("closure_shape")
    keys = set(value)
    if keys not in (_CLOSURE_KEYS, _CLOSURE_KEYS | {"absences"}):
        raise _unknown("closure_shape")
    if value["schema"] != "literate-ai/pinned-input-closure@1":
        raise _unknown("closure_schema")
    inputs = value["inputs"]
    absences = value.get("absences", [])
    if type(inputs) is not list or type(absences) is not list:
        raise _unknown("closure_shape")
    if "absences" in value and not absences:
        raise _unknown("closure_shape")
    if not inputs and not absences:
        raise _unknown("closure_empty")
    if len(inputs) + len(absences) > maximum_files:
        raise _unknown("closure_count")
    seen: set[str] = set()
    seen_paths: set[Path] = set()
    sizes = 0
    planned_inputs = []
    planned_absences = []

    def one_path(labels: list[str]) -> Path:
        # The owner merges every label of one (path, boundary) into ONE entry
        # and keeps that entry's labels sorted.
        if labels != sorted(labels):
            raise _unknown("closure_label_order")
        paths = {label_path(label) for label in labels}
        if len(paths) != 1:
            raise _unknown("closure_label_paths")
        (path,) = paths
        if path in seen_paths:
            raise _unknown("closure_path_duplicate")
        seen_paths.add(path)
        try:
            relative = path.relative_to(boundary)
        except ValueError as exc:
            raise _unknown("closure_boundary") from exc
        if not relative.parts:
            raise _unknown("closure_boundary")
        return path

    for item in inputs:
        if type(item) is not dict or set(item) != {
            "labels",
            "content_identity",
            "bytes",
        }:
            raise _unknown("closure_entry")
        labels = item["labels"]
        if type(labels) is not list or not labels:
            raise _unknown("closure_label")
        labels = [_label(label, seen) for label in labels]
        identity = item["content_identity"]
        size = item["bytes"]
        if type(identity) is not str or not _SHA256.fullmatch(identity):
            raise _unknown("closure_entry")
        if type(size) is not int or not 0 <= size <= maximum_file:
            raise _unknown("closure_entry")
        sizes += size
        if sizes > total:
            raise _unknown("closure_bytes")
        planned_inputs.append((labels, identity, one_path(labels)))
    for item in absences:
        if type(item) is not dict or set(item) != {"labels", "missing_components"}:
            raise _unknown("closure_entry")
        labels = item["labels"]
        if type(labels) is not list or not labels:
            raise _unknown("closure_label")
        labels = [_label(label, seen) for label in labels]
        path = one_path(labels)
        missing = item["missing_components"]
        depth = len(path.relative_to(boundary).parts)
        if type(missing) is not int or not 1 <= missing <= depth:
            raise _unknown("closure_absence")
        planned_absences.append((labels, missing, path))
    # The owner's order: entries sorted by their label tuple.
    for planned in (planned_inputs, planned_absences):
        order = [tuple(labels) for labels, _value, _path in planned]
        if order != sorted(order):
            raise _unknown("closure_order")
    count, total_bytes = value["file_count"], value["total_bytes"]
    if type(count) is not int or count != len(inputs):
        raise _unknown("closure_file_count")
    if type(total_bytes) is not int or total_bytes != sizes:
        raise _unknown("closure_total_bytes")
    document: dict[str, object] = {
        "schema": "literate-ai/pinned-input-closure@1",
        "inputs": [
            {"labels": labels, "content_identity": identity, "bytes": item["bytes"]}
            for (labels, identity, _path), item in zip(
                planned_inputs, inputs, strict=True
            )
        ],
    }
    if planned_absences:
        document["absences"] = [
            {"labels": labels, "missing_components": missing}
            for labels, missing, _path in planned_absences
        ]
    claimed = value["identity"]
    if type(claimed) is not str or claimed != canonical_identity(document).uri:
        raise _unknown("closure_identity")
    return planned_inputs, planned_absences


def _replay(closure, planned_inputs, planned_absences, boundary) -> None:
    """Pin exactly the preflighted labels at their recorded identities."""

    for labels, identity, path in planned_inputs:
        for label in labels:
            closure.pin(
                path, boundary=boundary, label=label, expected_identity=identity
            )
    for labels, _missing, path in planned_absences:
        for label in labels:
            closure.pin_absent(path, boundary=boundary, label=label)


# ---------------------------------------------------------------------------
# The untrusted selection hint
# ---------------------------------------------------------------------------


# What the zero-child consumer establishes about the producer's S, and what it
# cannot (S4d item 3). Each established field is checked against the
# consumer's own derivation BEFORE the pin is rebuilt; S's identity is the
# pin's ``semantic-subject`` role, so a reconstructed pin binds exactly an S
# whose established fields are the consumer's own facts.
SUBJECT_ESTABLISHED = (
    "schema",
    "complete",
    "outcome",
    "mediation",
    "startup_archive",
    "runtime",
    "modules:served",
    "modules:served-stdlib",
    "modules:startup-archive",
    "modules:main",
    "residuals",
    "open_residuals",
)
# Never established by a zero-child consumer: the producer child's observed
# execution subject (native images, image history, data mappings, import
# system, interpreter configuration, runtime facts, toolchain identity) is
# carried in S only as the digest ``subject_observation``; and the names of
# the built-in and frozen modules the child loaded. These are behaviour of the
# producer's child, so ``consumer-subject-not-observed`` stays open.
# Built-in and frozen names are bounded by the reviewed runtime inventory
# (contracts/mediated_consumer_inventory); which of them were imported is the
# child's behaviour.
SUBJECT_BOUNDED = ("modules:built-in", "modules:frozen")
# ``subject_observation`` is recomputed from the published ``subject_sections``
# and every section is bound: exact where the consumer derives it (flags,
# environment, bytecode mode, empty native/startup/data sections, interpreter
# configuration absences, startup archive, mediation policy/namespace/launch/
# kernel inputs/projection), equal to the reviewed record of the pinned
# runtime (runtime facts, toolchain identity), or bounded by its own namespace
# and the reviewed inventory (images, history, loader, import-system modules).
# What stays unestablished is behaviour only: WHICH bounded images and modules
# the child used, and that the child computed R; the signed S carries them.
SUBJECT_UNESTABLISHED = (
    "behaviour:mediation.images",
    "behaviour:mediation.history",
    "behaviour:import-system-modules",
    "behaviour:modules:built-in",
    "behaviour:modules:frozen",
)
_SUBJECT_KEYS = frozenset(
    {
        "schema",
        "subject_observation",
        "complete",
        "residuals",
        "open_residuals",
        "startup_archive",
        "runtime",
        "modules",
        "outcome",
        "mediation",
        "subject_sections",
    }
)
_SECTION_NAMES = (
    "native-images",
    "startup-modules",
    "interpreter-configuration",
    "runtime-facts",
    "import-system-modules",
    "data-mappings",
    "bytecode-cache",
    "flags",
    "environment",
    "toolchain",
    "startup-archive",
    "mediation",
)
_IMPORT_SYSTEM = {"BuiltinImporter": "built-in", "FrozenImporter": "frozen"}


def _module_name(member: str) -> str:
    parts = _stdlib_member(member)[: -len(".py")].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def bind_consumer_subject(
    subject: dict,
    *,
    runtime,
    unit_modules: tuple[str, ...],
    stdlib_members: tuple[str, ...],
    archive,
    section: dict,
    namespace,
) -> tuple[str, tuple[str, ...]]:
    """Bind every S field a zero-child consumer can establish; refuse any other.

    Established from the consumer's own facts:
    - the exact S key set, schema, ``complete`` false and a PASS outcome;
    - the mediation section, equal to the consumer's own P section;
    - the startup archive: the consumer's sealed digest and exactly the
      reviewed ``STARTUP_ARCHIVE_MODULES``;
    - the runtime report: exactly the profile runtime's version, cache tag and
      the reviewed ``EXPECTED_RUNTIME_FLAGS``;
    - the module inventory, sorted and unique: ``served`` is exactly the
      approved unit modules the consumer pinned, ``served-stdlib`` is exactly
      the replayed stdlib closure (name and member), ``startup-archive`` is
      exactly the archive's modules, ``__main__`` is the one ``none``; every
      other entry is ``built-in`` or ``frozen`` with no origin;
    - ``residuals`` within the reviewed subject residuals and including every
      always-open one, and ``open_residuals`` exactly the derivation from
      them, the mediation residuals and ``CLOSED_BY_CONTRACT``, so no residual
      can be dropped from a signed S.

    Returns the unestablished ``subject_observation`` digest and the residuals.
    """

    from literate_ai.adapters.roadmap_unit import RoadmapOutcome
    from literate_ai.contracts import native_mediation as mediation_policy
    from literate_ai.contracts.roadmap_unit import (
        CLOSED_BY_CONTRACT,
        EXPECTED_RUNTIME_FLAGS,
        REQUIRED_OPEN_RESIDUALS,
        RUNTIME_SUBJECT_RESIDUALS,
        STARTUP_ARCHIVE_MODULES,
    )

    if type(subject) is not dict or set(subject) not in (
        _SUBJECT_KEYS,
        _SUBJECT_KEYS | {"kernel_inputs_closure"},
    ):
        raise _unknown("subject_shape")
    if (
        subject["schema"] != "literate-ai/roadmap-bound-unit-subject@1"
        or subject["complete"] is not False
    ):
        raise _unknown("subject_shape")
    if subject["outcome"] != RoadmapOutcome("pass").to_dict():
        raise _unknown("subject_outcome")
    if subject["mediation"] != section:
        raise _unknown("projection_drift")
    observed = subject["subject_observation"]
    if type(observed) is not str or not _SHA256.fullmatch(observed):
        raise _unknown("subject_shape")
    reviewed_archive = [list(item) for item in STARTUP_ARCHIVE_MODULES]
    if subject["startup_archive"] != {
        "digest": archive.digest,
        "modules": reviewed_archive,
    }:
        raise _unknown("subject_startup_archive")
    if subject["runtime"] != {
        "version": runtime.version,
        "cache_tag": runtime.cache_tag,
        "flags": dict(EXPECTED_RUNTIME_FLAGS),
    }:
        raise _unknown("subject_runtime")
    modules = subject["modules"]
    if type(modules) is not list or any(
        type(item) is not list
        or len(item) != 3
        or type(item[0]) is not str
        or type(item[1]) is not str
        or not (item[2] is None or type(item[2]) is str)
        for item in modules
    ):
        raise _unknown("subject_modules")
    names = [name for name, _kind, _origin in modules]
    if names != sorted(set(names)):
        raise _unknown("subject_modules")
    by_kind: dict[str, list[tuple[str, str | None]]] = {}
    for name, kind, origin in modules:
        by_kind.setdefault(kind, []).append((name, origin))
    stdlib = sorted((_module_name(member), member) for member in stdlib_members)
    expected = {
        "served": sorted((name, None) for name in unit_modules),
        "served-stdlib": stdlib,
        "startup-archive": sorted(
            (name, member) for name, member in STARTUP_ARCHIVE_MODULES
        ),
        "none": [("__main__", None)],
    }
    for kind, entries in expected.items():
        if sorted(by_kind.get(kind, [])) != entries:
            raise _unknown(f"subject_modules:{kind}")
    # Built-in and frozen modules: bounded by the reviewed inventory of the
    # pinned runtime, whose libpython (where both tables are compiled) the
    # consumer holds at the SAME approved digest.
    from literate_ai.contracts.mediated_consumer_inventory import (
        runtime_module_inventory,
    )

    inventory = runtime_module_inventory(runtime.name)
    approved = dict(runtime.shared_runtime_libraries)
    if (
        inventory is None
        or approved.get(inventory.libpython) != inventory.libpython_digest
    ):
        raise _unknown("subject_modules:inventory_unlisted")
    reviewed = {
        "built-in": frozenset(inventory.builtin_modules),
        "frozen": frozenset(inventory.frozen_modules),
    }
    # A reviewed alias of a frozen module is accepted only together with its
    # frozen target AND its installing module, itself loaded as a reviewed
    # frozen module or from the replayed (digest-pinned) stdlib closure.
    loaded_frozen = {name for name, _origin in by_kind.get("frozen", [])}
    installers = {name for name, _member in stdlib} | (
        loaded_frozen & reviewed["frozen"]
    )
    reviewed["frozen"] |= {
        alias
        for alias, target, installer in inventory.frozen_aliases
        if target in loaded_frozen
        and target in reviewed["frozen"]
        and installer in installers
    }
    for kind, entries in by_kind.items():
        if kind in expected:
            continue
        if (
            kind not in reviewed
            or any(origin is not None for _name, origin in entries)
            or not {name for name, _origin in entries} <= reviewed[kind]
        ):
            raise _unknown(f"subject_modules:{kind}")
    _bind_subject_sections(
        subject["subject_sections"],
        observed,
        runtime=runtime,
        archive=archive,
        section=section,
        namespace=namespace,
        inventory=inventory,
    )
    residuals, open_residuals = subject["residuals"], subject["open_residuals"]
    for value in (residuals, open_residuals):
        if (
            type(value) is not list
            or any(type(item) is not str for item in value)
            or value != sorted(set(value))
        ):
            raise _unknown("subject_residuals")
    # This consumer binds only a MEDIATED S (its mediation section equals the
    # consumer's own P, whose policy identity folds the reviewed
    # ``MEDIATED_SUBJECT_CLOSURES``). Under that policy the mediated S1
    # subject omits exactly those residuals, so they must be ABSENT here; every
    # other required-open residual must still appear. The unmediated subject
    # (bridge path, never bound here) keeps the full required set.
    closed = frozenset(
        name for name, _mechanism in mediation_policy.MEDIATED_SUBJECT_CLOSURES
    )
    if (
        set(residuals) & closed
        or not set(REQUIRED_OPEN_RESIDUALS) - closed <= set(residuals)
        or not set(residuals) <= set(RUNTIME_SUBJECT_RESIDUALS) - closed
    ):
        raise _unknown("subject_residuals")
    derived = sorted(
        (set(residuals) | set(mediation_policy.OPEN_RESIDUALS))
        - set(CLOSED_BY_CONTRACT)
    )
    # D70: the producer removes kernel-provided-inputs only through its live
    # witness and then attests it in S (``kernel_inputs_closure``). The
    # consumer drops it ONLY for a validated attestation bound to its own P.
    if "kernel_inputs_closure" in subject:
        kernel = _validated_kernel_closure(subject["kernel_inputs_closure"], section)
        derived = sorted(set(derived) - {kernel})
    if open_residuals != derived:
        raise _unknown("subject_residuals")
    return observed, tuple(open_residuals)


_KERNEL_CLOSURE_KEYS = frozenset(
    {"schema", "closed", "policy", "kernel_inputs", "projection", "enforced_profile"}
)


def _validated_kernel_closure(attestation, section: dict) -> str:
    """The residual a VALID S1 kernel-inputs attestation closes; else refuse.

    The attestation (contracts/native_mediation D70 interface) is the signed
    producer's statement that its final live witness closed the residual.
    The consumer binds it to its OWN zero-child P: exact keys, the reviewed
    schema and residual, the policy equal to P's and to the current policy
    identity, P's kernel-inputs and projection identities, a sha256
    ``enforced_profile`` (trusted only through the signed S), and no unbound
    kernel input today. Without the S1 policy names nothing closes.
    """

    try:
        from literate_ai.contracts.native_mediation import (
            KERNEL_INPUTS_CLOSURE_SCHEMA,
            KERNEL_INPUTS_RESIDUAL,
            UNBOUND_KERNEL_INPUTS,
        )
    except ImportError as exc:
        raise _unknown("subject_kernel_closure:policy_unavailable") from exc
    if type(attestation) is not dict or set(attestation) != _KERNEL_CLOSURE_KEYS:
        raise _unknown("subject_kernel_closure:shape")
    if attestation["schema"] != KERNEL_INPUTS_CLOSURE_SCHEMA:
        raise _unknown("subject_kernel_closure:schema")
    if attestation["closed"] != [KERNEL_INPUTS_RESIDUAL]:
        raise _unknown("subject_kernel_closure:closed")
    if (
        attestation["policy"] != section["policy"]
        or attestation["policy"] != mediation.mediation_policy_identity()
    ):
        raise _unknown("subject_kernel_closure:policy")
    if attestation["kernel_inputs"] != section["kernel_inputs"]:
        raise _unknown("subject_kernel_closure:kernel_inputs")
    if attestation["projection"] != section["projection"]:
        raise _unknown("subject_kernel_closure:projection")
    profile = attestation["enforced_profile"]
    if type(profile) is not str or not _SHA256.fullmatch(profile):
        raise _unknown("subject_kernel_closure:enforced_profile")
    if UNBOUND_KERNEL_INPUTS:
        raise _unknown("subject_kernel_closure:unbound_kernel_inputs")
    return KERNEL_INPUTS_RESIDUAL


def _bind_subject_sections(
    payload, observed: str, *, runtime, archive, section, namespace, inventory
) -> None:
    """Recompute ``subject_observation`` and bind every published section."""

    from literate_ai.adapters.builders.python import (
        _subject_identity,
        subject_observation_identity,
    )
    from literate_ai.contracts.roadmap_unit import (
        BOUND_ENVIRONMENT,
        INTERPRETER_FLAGS,
        STARTUP_ARCHIVE_MODULES,
    )

    if (
        type(payload) is not dict
        or set(payload) != {"schema", "sections"}
        or payload["schema"] != "literate-ai/python-execution-subject-observation@1"
        or type(payload["sections"]) is not list
        or any(
            type(item) is not list or len(item) != 2 or type(item[0]) is not str
            for item in payload["sections"]
        )
        or [name for name, _value in payload["sections"]] != list(_SECTION_NAMES)
    ):
        raise _unknown("subject_sections:shape")
    if subject_observation_identity(payload) != observed:
        raise _unknown("subject_sections:observation")
    sections = dict(payload["sections"])
    executable = Path(runtime.runtime_executable)
    configuration = []
    for candidate in (executable.parent, executable.parent.parent):
        path = str(candidate / "pyvenv.cfg")
        entry = namespace.entries.get(path)
        if entry is None or entry.kind != "absent":
            raise _unknown("subject_sections:interpreter-configuration")
        configuration.append({"path": path, "content": None})
    exact = {
        "native-images": [],
        "startup-modules": [],
        "data-mappings": [],
        "bytecode-cache": "namespace-excluded",
        "flags": list(INTERPRETER_FLAGS),
        "environment": _subject_identity(
            (("environment", tuple(sorted(BOUND_ENVIRONMENT))),)
        ),
        "interpreter-configuration": configuration,
        "runtime-facts": [list(item) for item in inventory.runtime_facts],
        "toolchain": inventory.toolchain_identity,
        "startup-archive": {
            "digest": archive.digest,
            "size": archive.size,
            "members": [list(item) for item in archive.members],
            "modules": [list(item) for item in STARTUP_ARCHIVE_MODULES],
        },
    }
    # The reviewed record must agree with every fact the supported-runtime
    # contract itself determines.
    prefix = repr(str(executable.parent.parent))
    facts = dict(inventory.runtime_facts)
    if (
        facts.get("executable") != repr(runtime.runtime_executable)
        or any(
            facts.get(name) != prefix
            for name in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix")
        )
        or facts.get("stdlib_dir") != repr(runtime.stdlib_dir)
        or facts.get("version") != repr(runtime.version)
        or facts.get("implementation") != repr(("cpython", runtime.cache_tag))
    ):
        raise _unknown("subject_sections:inventory_contract")
    for name, value in exact.items():
        if sections[name] != value:
            raise _unknown(f"subject_sections:{name}")
    # Import-system modules: unique, sorted, each from a reviewed importer and
    # inside the reviewed inventory of the pinned runtime.
    reviewed = {
        "built-in": frozenset(inventory.builtin_modules) | {"__main__"},
        "frozen": frozenset(inventory.frozen_modules),
    }
    imported = sections["import-system-modules"]
    if (
        type(imported) is not list
        or any(
            type(item) is not list
            or len(item) != 2
            or item[1] not in _IMPORT_SYSTEM
            or item[0] not in reviewed[_IMPORT_SYSTEM[item[1]]]
            for item in imported
        )
        or [item[0] for item in imported] != sorted({item[0] for item in imported})
    ):
        raise _unknown("subject_sections:import-system-modules")
    # Mediation: P's components exactly; every image, history and loader key a
    # sealed file of the consumer's OWN bound namespace, at the same digest and
    # size; no data mapping.
    mediated = sections["mediation"]
    if type(mediated) is not dict or set(mediated) != {
        "policy",
        "namespace",
        "launch",
        "kernel_inputs",
        "loader",
        "images",
        "history",
        "data",
        "projection",
    }:
        raise _unknown("subject_sections:mediation")
    for name in ("policy", "namespace", "launch", "kernel_inputs", "projection"):
        if mediated[name] != section[name]:
            raise _unknown(f"subject_sections:mediation.{name}")
    if mediated["data"] != []:
        raise _unknown("subject_sections:mediation.data")

    def sealed(key) -> bool:
        entry = namespace.entries.get(key) if type(key) is str else None
        return bool(entry is not None and entry.is_file and entry.digest)

    images, history = mediated["images"], mediated["history"]
    if (
        type(images) is not list
        or type(history) is not list
        or any(
            type(item) is not list
            or len(item) != 3
            or not sealed(item[0])
            or namespace.entries[item[0]].digest != item[1]
            or namespace.entries[item[0]].size != item[2]
            for item in images
        )
        or history != sorted(set(history))
        or not all(sealed(key) for key in history)
        or not {item[0] for item in images} <= set(history)
        or mediated["loader"] not in {item[0] for item in images}
    ):
        raise _unknown("subject_sections:mediation.images")


def selection_key(
    *,
    profile: str,
    consumer: ContentIdentity,
    target: ContentIdentity,
    project_observation: ContentIdentity,
    units: str,
    startup: str,
    startup_archive: str,
    projection: str,
) -> ContentIdentity:
    """K: the ONE construction the zero-child consumer and the producer use."""

    if (
        type(consumer) is not ContentIdentity
        or type(target) is not ContentIdentity
        or type(project_observation) is not ContentIdentity
        or any(
            type(value) is not str or not _SHA256.fullmatch(value)
            for value in (profile, units, startup, startup_archive, projection)
        )
    ):
        raise _unknown("selection_key_invalid")
    return canonical_identity(
        {
            "schema": SELECTION_KEY_SCHEMA,
            "profile": profile,
            "consumer": consumer.uri,
            "target": target.uri,
            "project_observation": project_observation.uri,
            "units": units,
            "startup": startup,
            "startup_archive": startup_archive,
            "projection": projection,
        }
    )


def producer_selection_key(
    documents: BoundUnitDocuments, profile_name: str
) -> ContentIdentity:
    """K from a mediated producer's OWN documents, for its selection hint.

    The production hint writer (S4d item 5). The profile is the operator's
    configured name and must be the reviewed one; the documents must be the
    mediated profile's: their target is the profile-derived T, their consumer
    contract is C rebuilt from S's mediation section, and M names the same
    runtime namespace. Every other input to K (project observation, unit and
    startup closures, archive digest, projection P) is read from the signed
    documents, so the consumer, which derives each from its own facts, finds
    the hint only when they agree. Any disagreement is Unknown: the producer
    publishes nothing rather than a hint no consumer could use.
    """

    import platform
    import sys

    from literate_ai.adapters.roadmap_unit import (
        roadmap_bound_unit_consumer_identity,
        roadmap_mediated_profile_target_identity,
    )
    from literate_ai.contracts.roadmap_unit import (
        SUPPORTED_RUNTIMES,
        mediated_consumer_profile,
        mediated_consumer_profile_document,
    )

    if type(documents) is not BoundUnitDocuments:
        raise _unknown("hint_documents_invalid")
    profile = mediated_consumer_profile(profile_name)
    if profile is None:
        raise _unknown("profile_unlisted")
    runtimes = [item for item in SUPPORTED_RUNTIMES if item.name == profile.runtime]
    if len(runtimes) != 1:
        raise _unknown("profile_runtime_unlisted")
    (runtime,) = runtimes
    if (runtime.platform, runtime.machine) != (sys.platform, platform.machine()):
        raise _unknown("profile_platform")
    if documents.target != roadmap_mediated_profile_target_identity(runtime):
        raise _unknown("hint_target_profile_mismatch")
    subject = bounded_json(documents.subject_bytes, maximum_bytes=MAXIMUM_SUBJECT_BYTES)
    manifest = bounded_json(
        documents.manifests_bytes, maximum_bytes=MAXIMUM_MANIFEST_BYTES
    )
    if type(subject) is not dict or type(manifest) is not dict:
        raise _unknown("hint_documents_invalid")
    section = subject.get("mediation")
    if type(section) is not dict or type(section.get("projection")) is not str:
        raise _unknown("hint_not_mediated")
    if documents.consumer_contract != roadmap_bound_unit_consumer_identity(
        mediation=section
    ):
        raise _unknown("hint_consumer_mismatch")
    if set(manifest) != _MANIFEST_KEYS or (
        manifest["mediated_namespace"] != section.get("runtime_namespace")
    ):
        raise _unknown("hint_documents_invalid")
    try:
        units = manifest["units"]["identity"]
        startup = manifest["startup"]["identity"]
        archive = manifest["startup_archive"]["digest"]
    except (KeyError, TypeError) as exc:
        raise _unknown("hint_documents_invalid") from exc
    if subject.get("startup_archive", {}).get("digest") != archive:
        raise _unknown("hint_documents_invalid")
    return selection_key(
        profile=canonical_identity(
            mediated_consumer_profile_document(profile, runtime)
        ).uri,
        consumer=documents.consumer_contract,
        target=documents.target,
        project_observation=documents.binding.project_revision_identity,
        units=units,
        startup=startup,
        startup_archive=archive,
        projection=section["projection"],
    )


def selection_hint_path(index_root: Path, key: ContentIdentity) -> Path:
    if type(key) is not ContentIdentity:
        raise TypeError("a selection key is a content identity")
    return Path(index_root) / SELECTION_DIRECTORY / f"{key.digest}.json"


def read_selection_hint(index_root: Path, key: ContentIdentity) -> bytes | None:
    """A bounded private read of the hint for ``key``; None when there is none."""

    from literate_ai._filesystem import (
        UnsafeFilesystemPathError,
        require_safe_directory,
    )

    path = selection_hint_path(index_root, key)
    try:
        require_safe_directory(path.parent, allow_missing=True)
    except (OSError, UnsafeFilesystemPathError) as exc:
        raise _unknown("hint_unsafe") from exc
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _unknown("hint_unsafe") from exc
    try:
        facts = os.fstat(descriptor)
        if (
            not stat.S_ISREG(facts.st_mode)
            or facts.st_uid != os.geteuid()
            or facts.st_nlink != 1
            or stat.S_IMODE(facts.st_mode) & 0o022
            or not 1 <= facts.st_size <= MAXIMUM_HINT_BYTES
        ):
            raise _unknown("hint_unsafe")
        content = os.read(descriptor, MAXIMUM_HINT_BYTES + 1)
        if len(content) != facts.st_size:
            raise _unknown("hint_unsafe")
        return content
    finally:
        os.close(descriptor)


def _parse_hint(raw: bytes, key: ContentIdentity) -> tuple[ContentIdentity, ...]:
    hint = bounded_json(raw, maximum_bytes=MAXIMUM_HINT_BYTES, maximum_depth=2)
    if type(hint) is not dict or set(hint) != {"schema", "key", "pin", "plan"}:
        raise _unknown("hint_shape")
    if hint["schema"] != SELECTION_HINT_SCHEMA or hint["key"] != key.uri:
        raise _unknown("hint_key")
    values = []
    for name in ("pin", "plan"):
        value = hint[name]
        if type(value) is not str or not _SHA256.fullmatch(value):
            raise _unknown("hint_shape")
        values.append(ContentIdentity.parse_uri(value))
    return tuple(values)


def selection_hint_bytes(
    key: ContentIdentity, pin: ContentIdentity, plan: ContentIdentity
) -> bytes:
    """The canonical hint document (written only by a producer or a test fixture)."""

    return canonical_json_bytes(
        {
            "schema": SELECTION_HINT_SCHEMA,
            "key": key.uri,
            "pin": pin.uri,
            "plan": plan.uri,
        }
    )


# ---------------------------------------------------------------------------
# A deadline that follows the S4c operation deadline (only ever tightens)
# ---------------------------------------------------------------------------


class _OuterMediationDeadline(mediation.MediationDeadline):
    """A ``MediationDeadline`` that reads the S4c deadline's CURRENT expiry."""

    __slots__ = ("_outer",)

    def __init__(self, outer: DevelopmentEvidenceDeadline) -> None:
        super().__init__(outer.monotonic, clock=outer.clock)
        self._outer = outer

    def _current(self) -> float:
        self._value = min(self._value, self._outer.monotonic)
        return self._value

    @property
    def value(self) -> float:
        return self._current()

    def remaining(self) -> float:
        return self._current() - self.now()

    def expired(self) -> bool:
        return self.remaining() <= 0

    def require(self, phase: str) -> None:
        if self.expired():
            raise mediation.MediationUnknown(f"deadline:{phase}")


# ---------------------------------------------------------------------------
# The selection
# ---------------------------------------------------------------------------


class MediatedInputSelection:
    """The S4c ``BoundUnitObservation`` of the zero-child mediated consumer.

    ``documents`` are the producer's documents. R, B and M are byte-equal to
    the consumer's own constructions; S is untrusted until S4c graph
    verification. ``result`` is None: nothing was executed here.
    ``recheck_subject`` and ``require_current`` re-observe owned inputs only and
    start no process. It is held only by the S4c operation that issued it.
    """

    def __init__(self, key, held) -> None:
        if key is not _ISSUE:
            raise TypeError("a mediated input selection is issued by its observer")
        self._owner = mediation._owner_key()
        self._held = held
        self.documents: BoundUnitDocuments = held["documents"]
        self.result = None
        self.selection_key: ContentIdentity = held["key"]

    def __copy__(self):
        raise TypeError("a mediated input selection cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("a mediated input selection cannot be copied")

    def __reduce__(self):
        raise TypeError("a mediated input selection cannot be serialized")

    def _require_live(self) -> None:
        if not mediation._is_owner(self._owner):
            raise _unknown("foreign_owner")
        if self._held.get("closed"):
            raise _unknown("retired")

    def recheck_subject(self, *, deadline: DevelopmentEvidenceDeadline) -> None:
        """Zero-child second currentness: a FRESH bind must give the same P."""

        self._require_live()
        held = self._held
        if deadline is not held["deadline"]:
            raise _unknown("deadline_not_owned")
        deadline.remaining()
        projection, _owned, close = _bind_projection(
            held["runtime"], deadline, held["root_for_owned"]
        )
        try:
            if projection.identity != held["projection"].identity:
                raise _unknown("recheck_drift")
        finally:
            close()
        _recheck_inputs(held)
        deadline.remaining()

    def require_current(self) -> None:
        """Owned local checks only: no process, resolver, provider or callback."""

        self._require_live()
        held = self._held
        _recheck_inputs(held)
        try:
            held["namespace"].require_intact(held["mediation_deadline"])
        except mediation.MediationUnknown as exc:
            raise _unknown(f"namespace:{exc.reason}") from exc
        from literate_ai.adapters.builders.python import _require_startup_archive
        from literate_ai.projects import ProjectConfigurationStore

        try:
            _require_startup_archive(held["archive"])
        except Exception as exc:  # noqa: BLE001 - every change is Unknown
            raise _unknown("archive_changed") from exc
        root = held["root"]
        if ProjectConfigurationStore.context(root) != held["context"]:
            raise _unknown("project_context_changed")
        again = ProjectConfigurationStore(root).read()
        snapshot = held["snapshot"]
        if (
            again.root != snapshot.root
            or again.content != snapshot.content
            or again.manifest_path != snapshot.manifest_path
            or again.directory_binding != snapshot.directory_binding
        ):
            raise _unknown("project_manifest_changed")
        if self.documents is not held["documents"]:
            raise _unknown("documents_not_issued")

    def close(self) -> None:
        """Release everything once; only the issuing owner may (retire)."""

        if not mediation._is_owner(self._owner) or self._held.get("closed"):
            return
        self._held["closed"] = True
        _release(self._held)


_ISSUE = object()


def _recheck_inputs(held) -> None:
    from literate_ai.adapters.builders.python import held_descriptor_digest

    for name in ("data", "units", "startup", "stdlib"):
        try:
            held[name].require_unchanged()
        except Exception as exc:  # noqa: BLE001 - every change is Unknown
            raise _unknown(f"{name}_changed") from exc
    for descriptor, identity in held["runtime_files"]:
        try:
            held_descriptor_digest(descriptor, identity, deadline=None)
        except Exception as exc:  # noqa: BLE001 - every change is Unknown
            raise _unknown("runtime_changed") from exc


def _release(held) -> None:
    failures = []
    for step in (
        lambda: held["authority"] and held["authority"].close(),
        lambda: held["archive"] and held["archive"].close(),
        lambda: [os.close(fd) for fd, _identity in held["runtime_files"]],
        lambda: held["owned"] and shutil.rmtree(held["owned"], ignore_errors=True),
    ):
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - every step runs
            failures.append(exc)
    held["runtime_files"] = []
    if failures:
        raise failures[0]


def _seal_startup(runtime):
    """The startup closure at the runtime's APPROVED digests, and its sealed archive."""

    from literate_ai.adapters.builders.python import sealed_startup_archive
    from literate_ai.contracts.roadmap_unit import STARTUP_ARCHIVE_MODULES
    from literate_ai.projects import PinnedInputClosure

    approved = {
        (item.module, item.relative_path): item.digest
        for item in runtime.startup_modules
    }
    if set(approved) != set(STARTUP_ARCHIVE_MODULES):
        raise _unknown("startup_modules_unlisted")
    stdlib = Path(runtime.stdlib_dir)
    closure = PinnedInputClosure()
    sources = {}
    for name, member in STARTUP_ARCHIVE_MODULES:
        sources[member] = closure.pin(
            stdlib / member,
            boundary=stdlib,
            label=f"startup:{member}",
            expected_identity=approved[(name, member)],
        )
    archive = sealed_startup_archive(sources)
    if not hasattr(archive, "descriptor"):
        raise _unknown(f"archive_unsupported:{archive.reason}")
    return closure, archive


def _bind_projection(runtime, deadline, parent: Path, *, launch_inputs=None):
    """A fresh owned directory, archive and namespace, and P; no process.

    ``launch_inputs`` is the unit's ONE launch construction (default: the
    roadmap bound unit's, unchanged); the documentation unit (ADR 0081)
    passes its own so its P names exactly its children's launch.
    """

    from literate_ai.adapters.roadmap_runtime import (
        RuntimeInputsUnknown,
        mediated_namespace_identity,
        require_runtime_namespace,
        runtime_namespace_specs,
    )
    from literate_ai.adapters.roadmap_unit import roadmap_mediated_launch_inputs
    from literate_ai.contracts import native_mediation as mediation_policy

    _closure, archive = _seal_startup(runtime)
    held: dict[str, object] = {"archive": archive, "namespace": None, "owned": None}

    def release() -> BaseException | None:
        """Attempt EVERY step; return the first failure (never raise mid-way)."""

        first = None
        for step in (
            lambda: held["namespace"] is not None and held["namespace"].close(),
            lambda: held["archive"].close(),
            lambda: (
                held["owned"] is not None
                and shutil.rmtree(held["owned"], ignore_errors=True)
            ),
        ):
            try:
                step()
            except BaseException as exc:  # noqa: BLE001 - every step runs
                if first is None:
                    first = exc
        return first

    # Everything after the archive seal, the directory allocation included,
    # is under the one unconditional unwind.
    try:
        held["owned"] = tempfile.mkdtemp(prefix="litai-mediated-recheck-", dir=parent)
        held["namespace"] = mediation.bind_namespace(
            runtime_namespace_specs(runtime),
            cwd=mediation_policy.OWNED_CWD_KEY,
            owned_cwd=held["owned"],
            startup_archive=archive,
            deadline=_OuterMediationDeadline(deadline),
        )
        namespace = held["namespace"]
        require_runtime_namespace(runtime, namespace)
        arguments, environment = (launch_inputs or roadmap_mediated_launch_inputs)()
        projection = mediation.mediated_input_projection(
            namespace,
            executable=runtime.runtime_executable,
            arguments=arguments,
            environment=environment,
            runtime_namespace=mediated_namespace_identity(runtime),
        )
    except (RuntimeInputsUnknown, mediation.MediationUnknown) as exc:
        release()  # the primary refusal is kept
        raise _unknown(f"projection:{exc.reason}") from exc
    except BaseException:
        release()  # the primary error is kept
        raise
    owned = held["owned"]

    def close() -> None:
        failure = release()
        if failure is not None:
            raise failure

    return projection, owned, close


class MediatedInputObserver:
    """The S4c ``observe`` for the reviewed mediated profile; starts no process.

    ``last_key`` holds the selection key K computed by the latest call (a
    diagnostic for fixtures that must write a hint).
    """

    def __init__(
        self,
        root: Path,
        *,
        configuration_path: Path | None = None,
        package_root: Path | None = None,
    ) -> None:
        self.root = Path(os.path.abspath(root))
        self.configuration_path = configuration_path
        self.package_root = package_root
        self.last_key: ContentIdentity | None = None

    def __call__(
        self, deadline, handoff, *, release_isolation=None
    ) -> MediatedInputSelection:
        return self.observe(deadline, handoff, release_isolation=release_isolation)

    def observe(
        self, deadline, handoff, *, release_isolation=None
    ) -> MediatedInputSelection:
        """``release_isolation`` (ADR 0081, composed operation only) is the
        operation's ONE delegated release-signer isolation; the configuration
        load admits it instead of capturing again. None: unchanged."""
        from literate_ai.adapters.roadmap_unit import _outer_pass_reason

        if type(deadline) is not DevelopmentEvidenceDeadline:
            raise TypeError("deadline must be a DevelopmentEvidenceDeadline")
        deadline.remaining()
        reason = _outer_pass_reason(handoff)
        if reason is not None:
            raise _unknown(reason)
        held: dict[str, object] = {
            "authority": None,
            "archive": None,
            "owned": None,
            "runtime_files": [],
            "deadline": deadline,
        }
        kept = False
        try:
            selection = _select(self, deadline, held, release_isolation)
            handoff._on_retire(selection.close)
            kept = True
            return selection
        except DevelopmentEvidenceUnknown:
            raise
        except mediation.MediationUnknown as exc:
            raise _unknown(exc.reason) from exc
        except Exception as exc:  # noqa: BLE001 - observation only: Unknown
            code = getattr(exc, "code", None) or getattr(exc, "reason", None)
            raise _unknown(
                f"failed:{type(exc).__name__}" + (f":{code}" if code else "")
            ) from exc
        finally:
            if not kept:
                held["closed"] = True
                try:
                    _release(held)
                except Exception:  # noqa: BLE001 - the primary outcome is kept
                    pass


def _select(
    observer: MediatedInputObserver, deadline, held, release_isolation=None
) -> MediatedInputSelection:
    import platform
    import sys

    from literate_ai.adapters.builders.python import (
        held_descriptor_digest,
        open_held_file,
    )
    from literate_ai.adapters.development_evidence_configuration import (
        load_development_evidence_configuration,
        read_development_evidence_profile,
    )
    from literate_ai.adapters.development_evidence_store import (
        DevelopmentEvidenceIndexEntry,
        read_index_entry,
    )
    from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
    from literate_ai.adapters.roadmap_runtime import mediated_namespace_identity
    from literate_ai.adapters.roadmap_unit import (
        _MAXIMUM_DATA_FILE_BYTES,
        _MAXIMUM_DATA_TOTAL_BYTES,
        _bound_manifests_document,
        _bound_pin_documents,
        _bound_project_observation,
        _identity,
        _package_root,
        _served_modules,
        roadmap_bound_unit_consumer_identity,
        roadmap_mediated_profile_target_identity,
    )
    from literate_ai.contracts import native_mediation as mediation_policy
    from literate_ai.contracts.roadmap_unit import (
        BOUND_ENVIRONMENT,
        SUPPORTED_RUNTIMES,
        mediated_consumer_profile,
        mediated_consumer_profile_document,
    )
    from literate_ai.projects import (
        DEFAULT_MAXIMUM_PINNED_INPUT_FILES,
        PinnedInputClosure,
        ProjectConfigurationStore,
    )

    root = observer.root
    # 1. The operator-named profile (bootstrap: no trust), then its runtime.
    named = read_development_evidence_profile(path=observer.configuration_path)
    if named is None:
        raise _unknown("profile_unset")
    profile_name, configuration_identity = named
    profile = mediated_consumer_profile(profile_name)
    if profile is None:
        raise _unknown("profile_unlisted")
    runtimes = [item for item in SUPPORTED_RUNTIMES if item.name == profile.runtime]
    if len(runtimes) != 1:
        raise _unknown("profile_runtime_unlisted")
    (runtime,) = runtimes
    if (runtime.platform, runtime.machine) != (sys.platform, platform.machine()):
        raise _unknown("profile_platform")
    held["runtime"] = runtime
    # 2. The runtime files, held by descriptor at their APPROVED digests.
    approved = ((runtime.runtime_executable, runtime.runtime_digest),) + tuple(
        runtime.shared_runtime_libraries
    )
    for path, digest in approved:
        deadline.remaining()
        descriptor = open_held_file(path)
        try:
            # The digest owner reads time.monotonic; the S4c deadline (its own
            # clock) is checked around each bounded digest instead.
            identity = held_descriptor_digest(descriptor)
        except BaseException:
            os.close(descriptor)
            raise
        held["runtime_files"].append((descriptor, identity))
        if identity.digest != digest:
            raise _unknown("runtime_unapproved")
    deadline.remaining()
    target = roadmap_mediated_profile_target_identity(runtime)
    # 3. The project, inside the S4c pass (same owners as the producer).
    context = ProjectConfigurationStore.context(root)
    snapshot = ProjectConfigurationStore(root).read()
    if (
        snapshot.manifest_path != context.manifest_path
        or context.root != root
        or snapshot.root != root
    ):
        raise _unknown("project_context_mismatch")
    if context.framework_root == root and root.name != "litai":
        shape = "root"
    elif context.framework_root == root / "litai":
        shape = "contained"
    else:
        raise _unknown("project_shape_unsupported")
    held.update(root=root, context=context, snapshot=snapshot)
    project_observation = _bound_project_observation(context, snapshot, shape)
    units, _modules, reason = _served_modules(observer.package_root or _package_root())
    if reason is not None:
        raise _unknown(reason)
    held["units"] = units
    # 4. Startup closure, sealed archive, owned directory, namespace, P.
    startup, archive = _seal_startup(runtime)
    held["startup"], held["archive"] = startup, archive
    parent = Path(tempfile.mkdtemp(prefix="litai-mediated-select-"))
    held["owned"] = parent
    held["root_for_owned"] = parent
    owned = tempfile.mkdtemp(prefix="cwd-", dir=parent)
    mediation_deadline = _OuterMediationDeadline(deadline)
    held["mediation_deadline"] = mediation_deadline
    from literate_ai.adapters.roadmap_runtime import (
        require_runtime_namespace,
        runtime_namespace_specs,
    )
    from literate_ai.adapters.roadmap_unit import roadmap_mediated_launch_inputs

    namespace = mediation.bind_namespace(
        runtime_namespace_specs(runtime),
        cwd=mediation_policy.OWNED_CWD_KEY,
        owned_cwd=owned,
        startup_archive=archive,
        deadline=mediation_deadline,
    )
    try:
        held["authority"] = mediation.MediationAuthority(namespace)
    except BaseException:
        namespace.close()
        raise
    held["namespace"] = namespace
    require_runtime_namespace(runtime, namespace)
    arguments, environment = roadmap_mediated_launch_inputs()
    projection = mediation.mediated_input_projection(
        namespace,
        executable=runtime.runtime_executable,
        arguments=arguments,
        environment=environment,
        runtime_namespace=mediated_namespace_identity(runtime),
    )
    held["projection"] = projection
    deadline.remaining()
    section = {
        "policy": projection.policy,
        "namespace": projection.namespace,
        "launch": projection.launch,
        "kernel_inputs": projection.kernel_inputs,
        "runtime_namespace": projection.runtime_namespace,
        "projection": projection.identity,
    }
    consumer = roadmap_bound_unit_consumer_identity(mediation=section)
    # 5. The full configuration, scoped to exactly C and T, and bound to the
    #    bootstrap read.
    configuration = load_development_evidence_configuration(
        role="consumer",
        project_id=snapshot.definition.project_id,
        project_root=root,
        workflow=consumer,
        target=target,
        path=observer.configuration_path,
        release_isolation=release_isolation,
    )
    if configuration is None:
        raise _unknown("configuration_unavailable")
    if (
        configuration.configuration_identity != configuration_identity
        or configuration.mediated_profile != profile.name
    ):
        raise _unknown("configuration_changed")
    # 6. K, computed once from zero-child facts only.
    key = selection_key(
        profile=canonical_identity(
            mediated_consumer_profile_document(profile, runtime)
        ).uri,
        consumer=consumer,
        target=target,
        project_observation=project_observation,
        units=units.identity,
        startup=startup.identity,
        startup_archive=archive.digest,
        projection=projection.identity,
    )
    observer.last_key = key
    held["key"] = key
    # 7. UNTRUSTED hints: selection hint, index entry, objects (bounded).
    raw = read_selection_hint(configuration.index_root, key)
    if raw is None:
        raise _unknown("hint_missing")
    pin_identity, plan_identity = _parse_hint(raw, key)
    entry_raw = read_index_entry(configuration.index_root, pin_identity, plan_identity)
    if entry_raw is None:
        raise _unknown("entry_missing")
    entry = DevelopmentEvidenceIndexEntry.from_bytes(entry_raw)
    objects = entry.object_map
    store = FileSystemEvidenceStore(configuration.store_root)
    caps = {
        "subject": MAXIMUM_DOCUMENT_BYTES,
        "binding": MAXIMUM_DOCUMENT_BYTES,
        "manifests": MAXIMUM_MANIFEST_BYTES,
        "observation": MAXIMUM_SUBJECT_BYTES,
    }
    blobs = {}
    for role, cap in caps.items():
        reference = objects[role]
        if not 1 <= reference.size <= cap:
            raise _unknown(f"object_size:{role}")
        deadline.remaining()
        blobs[role] = store.get_bytes(reference)
    # 8. M: shape and bounds BEFORE any selected read, then exact replay.
    manifest = bounded_json(blobs["manifests"], maximum_bytes=MAXIMUM_MANIFEST_BYTES)
    if type(manifest) is not dict or set(manifest) != _MANIFEST_KEYS:
        raise _unknown("manifest_shape")
    if (
        manifest["schema"] != "literate-ai/roadmap-bound-unit-closures@1"
        or manifest["loader_inputs"] is not None
        or manifest["mediated_namespace"] != projection.runtime_namespace
    ):
        raise _unknown("manifest_shape")
    stdlib_dir = Path(runtime.stdlib_dir)
    # COMPLETE preflight of both closures before the first candidate read.
    data_inputs, data_absences = _closure_hint(
        manifest["data"],
        maximum_files=DEFAULT_MAXIMUM_PINNED_INPUT_FILES,
        maximum_file=_MAXIMUM_DATA_FILE_BYTES,
        total=_MAXIMUM_DATA_TOTAL_BYTES,
        label_path=lambda label: data_label_path(label, root=root, shape=shape),
        boundary=root,
    )
    stdlib_inputs, stdlib_absences = _closure_hint(
        manifest["stdlib"],
        maximum_files=DEFAULT_MAXIMUM_PINNED_INPUT_FILES,
        maximum_file=_MAXIMUM_DATA_FILE_BYTES,
        total=_MAXIMUM_DATA_TOTAL_BYTES,
        label_path=lambda label: stdlib_label_path(label, stdlib_dir=stdlib_dir),
        boundary=stdlib_dir,
    )
    deadline.remaining()
    data = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_DATA_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_DATA_TOTAL_BYTES,
    )
    _replay(data, data_inputs, data_absences, root)
    stdlib = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_DATA_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_DATA_TOTAL_BYTES,
    )
    _replay(stdlib, stdlib_inputs, stdlib_absences, stdlib_dir)
    held["data"], held["stdlib"] = data, stdlib
    deadline.remaining()
    own_manifests = _bound_manifests_document(
        data=data,
        units=units,
        stdlib=stdlib,
        startup=startup,
        archive=archive,
        mediation_section=section,
    )
    if canonical_json_bytes(own_manifests) != blobs["manifests"]:
        raise _unknown("manifest_drift")
    # 9. S stays UNTRUSTED. Every field the consumer can establish from its
    #    own facts must equal that derivation (consumer-subject binding).
    subject = bounded_json(blobs["observation"], maximum_bytes=MAXIMUM_SUBJECT_BYTES)
    if (
        type(subject) is not dict
        or subject.get("schema") != "literate-ai/roadmap-bound-unit-subject@1"
        or canonical_json_bytes(subject) != blobs["observation"]
    ):
        raise _unknown("subject_shape")
    if subject.get("mediation") != section:
        if (
            type(subject.get("mediation")) is not dict
            or "projection" not in (subject["mediation"])
        ):
            raise _unknown("projection_missing")
        raise _unknown("projection_drift")
    observed, residuals = bind_consumer_subject(
        subject,
        runtime=runtime,
        unit_modules=tuple(name for name, _member, _content in _modules),
        stdlib_members=tuple(
            label.removeprefix("stdlib:")
            for labels, _identity, _path in stdlib_inputs
            for label in labels
        ),
        archive=archive,
        section=section,
        namespace=namespace,
    )
    # 10. Every pin role from the producer's own construction; exact equality.
    environment_identity = _identity(
        {"environment": [list(item) for item in BOUND_ENVIRONMENT]}
    )
    shared = _bound_pin_documents(
        project_id=snapshot.definition.project_id,
        project_observation=project_observation,
        closure_identities=(
            data.identity,
            units.identity,
            stdlib.identity,
            startup.identity,
        ),
        archive_digest=archive.digest,
        subject_observation=observed,
        observation_document=subject,
        manifests=own_manifests,
        consumer=consumer,
        target=target,
        environment=environment_identity,
        mediation_section=section,
        remaining=deadline.remaining,
    )
    if shared.pin.identity != pin_identity or shared.plan != plan_identity:
        raise _unknown("pin_drift")
    if (
        shared.documents["R"] != blobs["subject"]
        or shared.documents["B"] != blobs["binding"]
        or shared.documents["M"] != blobs["manifests"]
        or shared.documents["S"] != blobs["observation"]
    ):
        raise _unknown("document_drift")
    documents = BoundUnitDocuments(
        pin=shared.pin,
        receipt=shared.receipt,
        binding=shared.binding,
        receipt_bytes=shared.documents["R"],
        binding_bytes=shared.documents["B"],
        manifests_bytes=shared.documents["M"],
        subject_bytes=shared.documents["S"],
        journal_bytes=None,
        consumer_contract=consumer,
        target=target,
        # S's bound open residuals (D70: kernel-provided-inputs only absent
        # through the reviewed closure checked above), plus the consumer's own.
        open_residuals=frozenset(residuals) | {CONSUMER_SUBJECT_RESIDUAL},
    )
    # D61: the reviewed per-subject native closure, issued only after the
    # full rebuild and binding above, for this consumer's own P.
    documents = issue_consumer_subject_closure(
        documents, projection=projection.identity
    )
    held["documents"] = documents
    deadline.remaining()
    return MediatedInputSelection(_ISSUE, held)


__all__ = [
    "CONSUMER_SUBJECT_RESIDUAL",
    "SELECTION_HINT_SCHEMA",
    "SELECTION_KEY_SCHEMA",
    "MediatedInputObserver",
    "MediatedInputSelection",
    "SUBJECT_BOUNDED",
    "SUBJECT_ESTABLISHED",
    "SUBJECT_UNESTABLISHED",
    "bind_consumer_subject",
    "bounded_json",
    "data_label_path",
    "producer_selection_key",
    "selection_key",
    "read_selection_hint",
    "selection_hint_bytes",
    "selection_hint_path",
    "stdlib_label_path",
]

"""`litai update` layout composition (PROJECT-LAYOUT-001 §5-§8).

This is an internal sequencer over the existing owners and their journals. It
writes no project file itself: every effect is planned, applied, compensated
and archived by its owner. The composer only

- detects the layout state (§5.1) and audits containment (§6.4), read-only;
- binds every owner step's plan into one ``update_plan_identity`` (§5.6);
- runs the steps inside one envelope with EXACT closure equality per owner
  (§6.2): a step's live plan must equal its bound plan before that owner
  writes, otherwise the envelope compensates in reverse through the owners'
  own recovery entry points (§7) and the result is non-zero;
- crosses the commit boundary only after every step and the audit succeed;
  after ``committed`` nothing is compensated and recovery only completes the
  owners' archival (constraint 3).

Lock order (§8.3): the composer is the only acquirer of L1 (layout lease) and
L2 (lifecycle coordinate, legacy then contained); owners borrow them and take
their own L3-L6.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import weakref
from collections.abc import Callable, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from literate_ai._filesystem import require_safe_directory
from literate_ai.adapters.project_layout_planning import (
    LEGACY_FRAMEWORK_DIRECTORIES,
    LEGACY_FRAMEWORK_FILES,
    LEGACY_LOCK_ROOTS,
    LEGACY_OUTPUT_SCOPES,
    ProjectLayoutPlanError,
    _fail,
)
from literate_ai.contracts import canonical_identity
from literate_ai.projects import ProjectConfigurationStore, ProjectError

PLAN_SCHEMA = "literate-ai/project-update-layout-plan@1"
UPDATE_SCHEMA = "literate-ai/composite-project-update@2"
RESULT_SCHEMA = "literate-ai/project-update-result@2"

NOT_DERIVED = "not-derived"
NATIVE = "native"
CONTAINED = "contained"
LEGACY = "legacy"
PARTIAL = "partial"
RECOVERY_REQUIRED = "recovery-required"
BLOCKED = "blocked"

_INITIALIZATION = (
    ".literate/initialization-origin.json",
    ".literate/initialization-baseline.json",
)
# Root producer records that are framework clutter once a project is
# contained (an application-root .literate is otherwise application).
_PRODUCER_RECORDS = (
    "initialization-origin.json",
    "initialization-baseline.json",
    "imports.json",
    "update-bases.json",
    "repository-parent.json",
    "repository-lineage.json",
    "conversion-authority.json",
    "harness-inventory.json",
    "legacy-harness-baseline.json",
    "legacy-wrapper-parity.json",
    "legacy-lift-shift.json",
    "conversion-authority.lock",
    "repository-lineage.lock",
)


# Root output coordinates whose ownership is decided by their real owners,
# never by name. ``_build``/``generated`` are decided by the cache owner's
# marker (``cache_root_ownership``); ``logs`` and ``.codegraph`` have no
# marker owner at the root of a contained project. An undecided coordinate is
# UNKNOWN and blocks unless the operator declares it application-owned
# (``--declare-application``, design §5.5); an absent marker is never a waiver.
_CACHE_KINDS = {"_build": "object", "generated": "generated-source"}
_OWNERLESS_OUTPUTS = frozenset({"logs", ".codegraph"})


@dataclass(frozen=True, slots=True)
class LayoutState:
    state: str
    root: Path
    reasons: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()
    update_plan_identity: str | None = None
    # int15: the public owner-recovery plan (no envelope, §7.3) whose
    # canonical identity IS ``update_plan_identity``.
    recovery_plan: dict | None = None
    # int19 (F-1): the read-only classification of the unwitnessed
    # (pre-witness development build) journals a typed envelope-less
    # refusal found; diagnostic only, never authority, never bound.
    legacy: tuple | None = None

    def to_dict(self) -> dict[str, Any]:
        value = {
            "state": self.state,
            "reasons": list(self.reasons),
            "findings": list(self.findings),
        }
        if self.unknown:
            value["unknown"] = list(self.unknown)
        if self.update_plan_identity is not None:
            value["update_plan_identity"] = self.update_plan_identity
        if self.recovery_plan is not None:
            value["recovery_plan"] = self.recovery_plan
        if self.legacy is not None:
            value["legacy"] = [dict(row) for row in self.legacy]
        return value


# --------------------------------------------------------------------------
# Read-only detection and audit


def _exists(path: Path) -> bool:
    return os.path.lexists(path)


def _provenance(directory: Path) -> str:
    """``absent``, ``derived`` or ``invalid`` (design §4.4).

    Derived only when both initialization records exist, parse as their
    contracts and bind each other. Partial or malformed provenance is never
    framework self-authoring: it is ``invalid`` and blocks.
    """
    from literate_ai.contracts import (
        ProjectInitializationBaseline,
        ProjectInitializationOrigin,
    )

    present = [_exists(directory / path) for path in _INITIALIZATION]
    if not any(present):
        return "absent"
    if not all(present):
        return "invalid"
    try:
        origin = ProjectInitializationOrigin.from_dict(
            json.loads((directory / _INITIALIZATION[0]).read_bytes())
        )
        baseline = ProjectInitializationBaseline.from_dict(
            json.loads((directory / _INITIALIZATION[1]).read_bytes())
        )
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return "invalid"
    return "derived" if baseline.origin_identity == origin.identity else "invalid"


def _derived(directory: Path) -> bool:
    return _provenance(directory) == "derived"


def _output_ownership(root: Path, name: str) -> str:
    """``framework``, ``unknown`` or ``foreign`` for one root output name."""
    kind = _CACHE_KINDS.get(name)
    if kind is None:
        return "unknown" if name in _OWNERLESS_OUTPUTS else "framework"
    from literate_ai.cache_directories import cache_root_ownership

    decision = cache_root_ownership(root / name, project_root=root, kind=kind)
    return {"owned": "framework", "foreign": "foreign"}.get(decision, "unknown")


def audit_root(
    root: Path,
    *,
    held: Sequence[str] = (),
    declared: Sequence[str] = (),
    root_literate_is_application: bool = False,
    native_application: bool = False,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (framework clutter, undecided members) at the application root.

    Read-only and bounded: it probes the finite §3.1/§3.2 coordinates and the
    root producer records, whether tracked, untracked or ignored; it never
    consults Git ignore status. ``held`` names root coordination the caller
    currently holds as L1/L2 (its owners retire it after release).
    ``declared`` names coordinates the operator declared application-owned;
    only an undecided coordinate may be declared.
    ``root_literate_is_application`` applies the context owner's rule for an
    already contained or native project: its root ``.literate/`` is
    application-owned (``ProjectConfigurationStore._observe_context``). The
    in-envelope audit, which starts from a legacy root, keeps counting it.
    ``native_application`` also preserves application-root authored files:
    native bootstrap owns no root skill, policy or bootstrap scripts. Control
    locks and runtime/output coordinates still use their existing checks.
    """
    from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION

    root = Path(root)
    findings, unknown = [], []
    for name in (
        *LEGACY_FRAMEWORK_FILES,
        *LEGACY_OUTPUT_SCOPES,
        *LEGACY_LOCK_ROOTS,
        ROOT_COORDINATION,
    ):
        if (
            native_application
            and name in LEGACY_FRAMEWORK_FILES
            and name != ".literate.project.json.write.lock"
        ):
            continue
        if name in held or not _exists(root / name):
            continue
        decision = (
            _output_ownership(root, name)
            if name in LEGACY_OUTPUT_SCOPES
            else "framework"
        )
        if decision == "framework":
            findings.append(name)
        elif name not in declared or decision == "foreign":
            unknown.append(name)
    for directory in LEGACY_FRAMEWORK_DIRECTORIES:
        base = root / directory
        if directory == ".literate":
            if root_literate_is_application:
                continue
            findings.extend(
                f".literate/{name}"
                for name in _PRODUCER_RECORDS
                if _exists(base / name) and f".literate/{name}" not in held
            )
        elif directory == "verification" and _exists(base / "current.json"):
            findings.append("verification/current.json")
    return tuple(sorted(set(findings))), tuple(sorted(set(unknown)))


def containment_audit(
    root: Path, *, held: Sequence[str] = (), declared: Sequence[str] = ()
) -> tuple[str, ...]:
    """Everything that prevents full containment (§6.4): clutter AND unknowns."""
    findings, unknown = audit_root(root, held=held, declared=declared)
    return tuple(sorted({*findings, *unknown}))


def undecided_root_members(root: Path) -> tuple[str, ...]:
    """Root members whose ownership is undecided (``--declare-application``)."""
    return audit_root(root, root_literate_is_application=True)[1]


def _pending_root_archival(root: Path, coordination) -> dict | None:
    """A committed envelope already archived while its root coordinate is not."""
    from literate_ai.adapters.project_layout_migration import (
        root_coordination_history,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        find_archived_committed,
    )

    if not coordination.project_scoped or not _exists(coordination.container):
        return None
    for value in find_archived_committed(root):
        metadata = [row for row in value["steps"] if row["owner"] == "metadata"]
        if metadata and not _exists(
            root_coordination_history(root, metadata[0]["plan_identity"])
        ):
            return value
    return None


ORPHAN_RECOVERY_SCHEMA = "literate-ai/project-layout-owner-recovery@1"
NATIVE_CLOSE_NOT_FINALIZED = "native close not finalized"
HISTORICAL_RETENTION_PROTECTED = "historical retention protected"
METADATA_NOT_TERMINAL = "metadata journal is not terminal"
# Owner coordinates under ``litai/.literate`` whose chain binding cannot be
# proved without an envelope (content: an opaque plan identity bound only by
# the composer's closed successor dispatch; output/config likewise). Their
# presence refuses an envelope-less recovery typed, before any write: never
# adopted, never rolled back, never carried away.
_UNBOUND_ORPHAN_PREFIXES = ("content-update-", ".content-stage-", "output-config-")


def _orphan_fail(message: str):
    _fail("owner_recovery_ambiguous", message)


def _scan(directory: Path) -> list[str]:
    """The catalog owner's BUDGETED entry scan (``project_layout_continuation.
    _names``: safe no-link directory, at most its explicit entry budget,
    typed ``entry_limit``); never an unbounded name list."""
    from literate_ai._filesystem import UnsafeFilesystemPathError
    from literate_ai.adapters.project_layout_continuation import _names

    try:
        return sorted(_names(Path(directory).absolute()))
    except UnsafeFilesystemPathError as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", f"owner coordinate is not a safe directory: {exc}"
        ) from exc


def _bounded_record(path: Path):
    """An owner intent read by the ORIGINAL owners' bounded direct-file
    reader (``project_layout_migration._file`` -> ``read_migration_file``:
    regular, no-follow, single link, size-capped, stamp/growth checked) BEFORE
    any decode; a FIFO, link or oversized leaf refuses typed unread."""
    from literate_ai._filesystem import UnsafeFilesystemPathError
    from literate_ai.adapters.project_layout_continuation import _unique
    from literate_ai.adapters.project_layout_migration import _file

    try:
        return json.loads(_file(Path(path))[1], object_pairs_hook=_unique)
    except UnsafeFilesystemPathError as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", f"owner intent is not a safe file: {exc}"
        ) from exc


def _native_or_none(decode, value):
    try:
        return list(decode(value))
    except (TypeError, ValueError):
        return None


def _orphan_metadata(root: Path, coordination, completed: bool) -> dict:
    """The live metadata journal, decoded by its owner's canonical loader under
    the identity the journal itself binds (never a guess)."""
    from literate_ai.adapters.project_layout_migration import _file, _load_journal

    try:
        identity = json.loads(_file(coordination.journal / "intent.json")[1])["plan"][
            "plan_identity"
        ]
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the metadata journal intent is unreadable"
        ) from exc
    if type(identity) is not str:
        _fail("recovery_conflict", "the metadata journal identity is invalid")
    _journal, intent = _load_journal(coordination, identity)
    if intent["plan"].get("project") != str(root):
        _fail("recovery_conflict", "the metadata journal belongs to another worktree")
    future = intent.get("future_node")
    if completed and type(future) is not list:
        _fail("recovery_conflict", "the metadata journal records no placed directory")
    return {
        "plan_identity": identity,
        "journal_identity": canonical_identity(intent).uri,
        "future_node": future,
    }


def _orphan_base(root: Path, coordination) -> tuple[Path, bool] | None:
    """Where the placed directory is: ``litai`` (live), or the metadata
    journal's ``future`` while ITS rollback is interrupted (never both)."""
    placed, future = root / "litai", coordination.journal / "future"
    if _exists(placed) and _exists(future):
        _fail("recovery_conflict", "the placed directory has two custodies")
    if _exists(placed):
        return placed, True
    if _exists(future):
        return future, False
    return None


def _envelope_bound_names(coordination, metadata_identity: str) -> set[tuple]:
    """(prefix, canonical name) of the successor journals a RETAINED
    compensated envelope bound beside THIS metadata identity: their rolled-back
    journals are that envelope's history (PARTIAL compensation), never an
    envelope-less owner chain."""
    from literate_ai.adapters.project_layout_framework_transaction import (
        _canonical_name,
    )
    from literate_ai.adapters.project_layout_migration import (
        _compensated_successor_journals,
    )

    names = set()
    for owner, identity in _compensated_successor_journals(
        coordination, metadata_identity
    ):
        if owner == "framework":
            names.add(_canonical_name(identity))
        elif owner == "catalog":
            names.add(
                "catalog-placement-"
                + canonical_identity({"layout_plan": identity}).digest
            )
    return names


def _owner_journals(literate: Path, prefix: str, excluded: set) -> list[Path]:
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )
    from literate_ai.adapters.project_layout_rolled_back import is_chain_name

    return [
        literate / name
        for name in _scan(literate)
        if name.startswith(prefix)
        and not any(is_chain_name(name, canonical) for canonical in excluded)
        # A4 (§7.3): exactly a protecting U's Q row is never an owner journal.
        and not retained_excluded(literate / name)
    ]


def _catalog_evidence(journal: Path) -> list[str]:
    area = journal / "retired-source"
    return _scan(area) if _exists(area) else []


def _catalog_custody(root: Path, journal: Path, *, live: bool) -> dict:
    """ONE catalog journal (live or owner-rolled-back), under the identity it
    binds (``bound`` when composer-bound, else native), canonically decoded
    (``_decode_intent``); its native-close state decoded by the ORIGINAL
    source-closure owner (``source_closure_records``: pending names, exact
    records, archives) at the live base; a ``rolled-back`` marker must be the
    owner-issued one (``marker_present``)."""
    from literate_ai.adapters import component_namespace_closing as closing
    from literate_ai.adapters import project_layout_continuation as catalog

    try:
        retired = _catalog_evidence(journal)
        recorded = _bounded_record(journal / "intent.json")
        bound = recorded.get("bound")
        expected = (
            bound["plan_identity"]
            if bound is not None
            else recorded["plan"]["plan_identity"]
        )
    except ProjectLayoutPlanError:
        raise  # the bounded reader's own typed refusal, unchanged
    except (OSError, KeyError, TypeError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "a catalog journal is unreadable"
        ) from exc
    if type(expected) is not str or (
        live and catalog.journal_path(root, expected) != journal
    ):
        _fail("recovery_conflict", "the catalog journal binds another plan")
    journal, intent = catalog._decode_intent(root, expected, journal)
    rolled_back = _exists(journal / "rolled-back")
    if rolled_back and not catalog.marker_present(journal, intent, "rolled-back"):
        _fail("recovery_conflict", "the catalog rolled-back marker is not its owner's")
    if retired:
        if "retired-source" not in intent["journal_directories"]:
            _orphan_fail("a catalog journal without retired-source holds closures")
        if live:
            closing.source_closure_records(root, journal, intent)
    return {
        "plan_identity": expected,
        # int19 (F-1): the placing schema as the canonical ``_decode_intent``
        # accepted it (read-only; never re-read from the raw bytes).
        "schema": intent["schema"],
        "bound": intent.get("bound") is not None,
        "journal_identity": canonical_identity(intent).uri,
        "framework_node": intent["plan"]["framework_node"],
        "native_close": bool(retired),
        "rolled_back": rolled_back,
        "records": [f"retired-source/{name}" for name in retired],
    }


LEGACY_LADDER_UNPROVEN = "project.layout.legacy_ladder_unproven"


def _legacy_detail(exc) -> tuple | None:
    """The diagnostic classification an envelope-less refusal carries (int19,
    F-1), or ``None``. Never changes the refusal's code or message."""
    rows = getattr(exc, "legacy", None)
    return None if rows is None else tuple(dict(row) for row in rows)


def _placing_preflight(placing: dict) -> None:
    """int19 (F-1, LEGACY-LADDER-73 recommendation 9): at PLAN time, before
    any recovery/compensation payload write, the placing journals of an
    envelope-less owner chain must carry the
    owner-witnessed schema their own metadata-rollback residue admission
    accepts (``admit_framework_residue``: framework v4;
    ``admit_catalog_residue``: catalog continuation @3). A natively closed
    catalog @1/@2 or framework v1-v3 placing journal (an unreleased 1.4
    development build) would otherwise be compensated by the framework and
    catalog owners and then refused at the metadata rollback, leaving the
    tree written and stuck. The schema is the one the canonical custody
    decoder accepted (``placing``: owner -> (journal, custody)); nothing is
    whitelisted, rebaselined or re-read. Refuses typed
    ``legacy_ladder_unproven`` with a read-only ``legacy`` detail."""
    from literate_ai.adapters.project_layout_continuation import (
        _JOURNAL_V3 as catalog_witnessed,
    )
    from literate_ai.adapters.project_layout_framework_transaction import (
        _JOURNAL_V4 as framework_witnessed,
    )

    supported = {"framework": framework_witnessed, "catalog": catalog_witnessed}
    legacy = []
    for owner in ("framework", "catalog"):
        entry = placing.get(owner)
        if entry is None:
            continue
        journal, custody = entry
        if custody["schema"] == supported[owner]:
            continue
        legacy.append(
            {
                "owner": owner,
                "kind": "placing",
                "journal": ".literate/" + Path(journal).name,
                "placing_schema": custody["schema"],
                "supported_schema": supported[owner],
                "bound": custody["bound"],
                "native_close": custody["native_close"],
                "rolled_back": custody["rolled_back"],
            }
        )
    if legacy:
        error = ProjectLayoutPlanError(
            "legacy_ladder_unproven",
            "placing journals carry no owner-issued witness, so their residue "
            "cannot be proved for envelope-less recovery; nothing was "
            "recovered or compensated: "
            + ", ".join(
                f"{row['owner']} {row['journal']} ({row['placing_schema']})"
                for row in legacy
            ),
        )
        error.legacy = legacy
        raise error


_LEGACY_RENEWAL_SCHEMAS = {
    "framework": ("literate-ai/project-layout-framework-producer-renewal@1",),
    "catalog": (
        "literate-ai/catalog-producer-renewal@1",
        "literate-ai/catalog-producer-renewal@2",
    ),
}


def _renewal_rows(root: Path, owner: str, path: Path, live: bool):
    """READ-ONLY per-coordinate state of ONE renewal journal, computed by its
    owner's ORIGINAL canonical discovery/decoder (``_owner_decoded``: bounded
    reads, budgeted scan) and state classifier (``_state``). Never a guess:
    ``"unobserved"`` while the placed directory is in the metadata journal's
    ``future``; ``"undecodable"`` when the owner decoder refuses; a row the
    owner classifies as ambiguous is ``"ambiguous"``."""
    from literate_ai.adapters import project_layout_catalog_renewal as catalog
    from literate_ai.adapters import project_layout_framework_renewal as frame

    if not live:
        return "unobserved"
    module = frame if owner == "framework" else catalog
    try:
        for journal, decoded, _extra in module._owner_decoded(root):
            if journal != path:
                continue
            rows = {}
            for coordinate, row in decoded["entries"].items():
                try:
                    rows[coordinate] = module._state(root, journal, coordinate, row)
                except ProjectLayoutPlanError:
                    rows[coordinate] = "ambiguous"
            return rows
    except (ProjectLayoutPlanError, OSError, KeyError, TypeError, ValueError):
        return "undecodable"
    return "undecodable"


_FRAMEWORK_RENEWAL_WITNESSED = "literate-ai/project-layout-framework-producer-renewal@2"
_CATALOG_RENEWAL_WITNESSED = (
    "literate-ai/catalog-producer-renewal@3",
    "literate-ai/catalog-producer-renewal@4",
)


def _orphan_renewal(
    literate: Path,
    framework: dict | None,
    catalog: dict | None = None,
    *,
    root: Path | None = None,
    live: bool = True,
) -> dict:
    """The renewal journals of this owner chain, partitioned (int17 P2).

    Renewals are recovered by the placing owners (§7.1); this only lets the
    metadata rollback admit their exact residue. Every renewal journal is
    either BOUND (it binds ONE composer renewal step R: the chain gains
    ``renewal`` R, admitted by ``admit_renewal_residue``) or STANDALONE
    (witnessed, ``bound`` null: admitted by the PLACING owner's residue
    delegate under F or C and listed on that owner's recovery row). The
    partitions are disjoint: mixed bound and standalone renewals, a
    standalone renewal under a composer-bound placing journal, a bound
    renewal under a standalone placing journal, and a renewal naming another
    placing journal refuse typed (``owner_recovery_ambiguous``). A historical
    unwitnessed journal (framework v1, catalog @1/@2) keeps its exact typed
    refusal: no creation witness is fabricated and no security is
    rebaselined on observation. The candidates are proved EXACTLY and
    COMPLETELY equal to the owners' canonical discovery at the base the
    placed directory is at (the live ``litai`` or, while the metadata
    rollback is interrupted, its journal's ``future``)."""
    from literate_ai.adapters.project_layout_catalog_renewal import (
        bound_catalog_renewal_journals,
        standalone_catalog_renewal_journals,
    )
    from literate_ai.adapters.project_layout_framework_renewal import (
        bound_renewal_journals,
        standalone_renewal_journals,
    )

    root = literate.parent.parent if root is None else Path(root)
    custodies = {"framework": framework, "catalog": catalog}
    bound_candidates, bounds = [], set()
    standalone = {"framework": [], "catalog": []}
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    for name in _scan(literate):
        if not name.startswith(("framework-renewal-", "catalog-renewal-")):
            continue
        if retained_excluded(literate / name):
            continue  # A4 (§7.3): exactly a protecting U's Q row
        path = literate / name
        owner = "framework" if name.startswith("framework-renewal-") else "catalog"
        try:
            record = _bounded_record(path / "intent.json")
            schema = record.get("schema")
            bound = record.get("bound")
            if owner == "framework":
                witnessed = schema == _FRAMEWORK_RENEWAL_WITNESSED
                placed = record.get("plan_identity")
            else:
                witnessed = schema in _CATALOG_RENEWAL_WITNESSED
                placed = record.get("catalog_journal" if witnessed else "plan_identity")
        except ProjectLayoutPlanError:
            raise  # the bounded reader's own typed refusal, unchanged
        except (OSError, TypeError, ValueError, AttributeError) as exc:
            raise ProjectLayoutPlanError(
                "recovery_conflict", f"renewal journal is unreadable: {name}"
            ) from exc
        if not witnessed or (bound is not None and type(bound) is not str):
            # Historical unwitnessed renewal (compatibility gap, recorded).
            # The typed code and message are UNCHANGED (int17); int19 adds
            # only a separate read-only diagnostic for a KNOWN legacy schema.
            error = ProjectLayoutPlanError(
                "owner_recovery_ambiguous",
                f"renewal journal binds no renewal step: {name}",
            )
            if schema in _LEGACY_RENEWAL_SCHEMAS[owner]:
                custody = custodies[owner]
                error.legacy = [
                    {
                        "owner": owner,
                        "kind": "renewal",
                        "journal": ".literate/" + name,
                        "renewal_schema": schema,
                        # The placing journal it names, if it is this chain's.
                        "placing_schema": (
                            custody["schema"]
                            if custody is not None
                            and placed
                            in (
                                custody["plan_identity"],
                                custody.get("native_plan_identity"),
                            )
                            else None
                        ),
                        "markers": [
                            marker
                            for marker in ("renewed", "rolled-back")
                            if _exists(path / marker)
                        ],
                        "rows": _renewal_rows(root, owner, path, live),
                    }
                ]
            raise error
        custody = custodies[owner]
        if custody is None or placed != custody["plan_identity"]:
            _orphan_fail(f"renewal journal names another {owner} journal: {name}")
        if bound is None:
            if custody["bound"]:
                _orphan_fail(
                    f"a standalone renewal names a composer-bound {owner} "
                    f"journal: {name}"
                )
            standalone[owner].append(path)
        else:
            if not custody["bound"]:
                _orphan_fail(
                    f"a bound renewal names a standalone {owner} journal: {name}"
                )
            bound_candidates.append(path)
            bounds.add(bound)
    if bound_candidates and any(standalone.values()):
        _orphan_fail("renewal journals mix bound and standalone partitions")
    moved = None if live else literate.parent
    result = {"bound": None, "framework": [], "catalog": []}
    if bound_candidates:
        if len(bounds) != 1:
            _orphan_fail("renewal journals bind more than one renewal step")
        (bound,) = bounds
        discovered = [
            *bound_catalog_renewal_journals(root, bound, moved),
            *bound_renewal_journals(root, bound, moved),
        ]
        if sorted(discovered) != sorted(bound_candidates):
            _orphan_fail("renewal journals are not exactly the bound renewal step's")
        result["bound"] = bound
    discover = {
        "framework": standalone_renewal_journals,
        "catalog": standalone_catalog_renewal_journals,
    }
    for owner, custody in custodies.items():
        discovered = (
            []
            if custody is None
            else discover[owner](root, custody["plan_identity"], moved)
        )
        if sorted(discovered) != sorted(standalone[owner]):
            _orphan_fail(
                f"standalone renewal journals are not exactly the {owner} owner's"
            )
        result[owner] = sorted(path.name for path in discovered)
    return result


def _historical_state(root: Path, coordination):
    """The host-anchored §7.3 historical recovery state (read-only), or None
    when no anchor exists for this project."""
    from literate_ai.adapters.project_layout_historical_recovery import (
        historical_anchor_state,
    )

    return historical_anchor_state(Path(root), coordination)


def _historical_protection(root: Path, protects: list | None = None):
    """The PROTECTING retention of this root (§7.3 rev10 §3.6), re-validated
    with the child-set rule; when ``protects`` is given (V's bound records)
    the live anchors must bind exactly those. Refuses typed."""
    from literate_ai.adapters.project_layout_historical_retention import (
        load_retention,
        revalidate,
    )
    from literate_ai.adapters.project_layout_migration import layout_coordination

    retention = load_retention(Path(root), layout_coordination(Path(root)))
    if retention is None:
        _fail("recovery_unanchored", "the protecting historical anchors are gone")
    if protects is not None and retention.binding() != protects:
        _fail("anchor_invalid", "the protecting anchors are not the ones V bound")
    revalidate(retention)
    return retention


def _historical_renewals(literate: Path, framework, catalog, refusal) -> list:
    """(owner, schema) of every renewal journal of this chain, read by the
    bounded owner-intent reader, for the closed historical shape match. A
    renewal that is composer-bound or names another placing journal, or any
    unreadable one, re-raises the ORIGINAL refusal unchanged (never a wider
    admission)."""
    custodies = {"framework": framework, "catalog": catalog}
    rows = []
    try:
        for name in _scan(literate):
            if not name.startswith(("framework-renewal-", "catalog-renewal-")):
                continue
            owner = "framework" if name.startswith("framework-") else "catalog"
            record = _bounded_record(literate / name / "intent.json")
            custody = custodies[owner]
            if (
                custody is None
                or record.get("bound") is not None
                or record.get("plan_identity") != custody["plan_identity"]
            ):
                raise ValueError("renewal is not this chain's unbound renewal")
            rows.append((owner, record.get("schema")))
    except (ProjectLayoutPlanError, OSError, TypeError, ValueError, AttributeError):
        raise refusal from None
    return rows


def orphan_recovery_plan(root: Path, coordination, *, completed: bool) -> dict | None:
    """DESIGN.md §7.3 "owner journals without an envelope": the canonically
    bound, public owner-recovery plan, or ``None`` when no recovery is due.

    Read-only and lock-free. A native close is recognised from BOTH original
    closing owners' states in BOTH placing journals: framework source
    controls (staging, anchor, published control journal, closed record) and
    genuine source-namespace retirement (pending staging, closure record,
    archived root) in the framework journal; source-namespace retirement in
    the catalog journal. ``None`` (the row-16 PARTIAL continuation, unchanged)
    when no placing journal of this chain carries any closing evidence.

    STABLE ACROSS PROGRESS (option b): the plan is reconstructed from the
    canonically retained owner chain INCLUDING owner journals already rolled
    back by an earlier, interrupted run of this recovery (their closing
    evidence is retained residue), and while the metadata rollback itself is
    interrupted (placed directory in the metadata journal's ``future``). Only
    successor journals a retained compensated envelope bound beside this
    metadata identity are excluded (that envelope's PARTIAL history). The
    identity binds the chain and each owner's journal identity, never a
    progress state, so ``--expect-plan`` resumes the exact remaining reverse
    sequence with the original successor residue.

    The recovery is the §7.1 rows only, in reverse envelope order: framework
    (restores source controls, namespaces and its renewals), catalog (its
    namespace and renewals), then metadata with the exact successor residue.
    There is NO separate finalization or renewal recovery and nothing is
    recovered twice. Content/output journals (whose chain binding cannot be
    proved without an envelope) and any ambiguity refuse typed."""
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_framework_transaction import (
        close_evidence,
        framework_journal_custody,
    )
    from literate_ai.adapters.project_layout_native_identity import native_node

    root = Path(root)
    framework = catalog = renewal = historical = None
    renewals = {"framework": [], "catalog": []}
    observed = {}
    if completed:
        located = _orphan_base(root, coordination)
        if located is None:
            return None
        base, live = located
        literate = base / ".literate"
        if not _exists(literate):
            return None
        try:
            # Names only, before any decode: row 16 stays untouched.
            evidence = any(
                close_evidence(path)
                for path in _owner_journals(literate, "framework-placement-", set())
            ) or any(
                _catalog_evidence(path)
                for path in _owner_journals(literate, "catalog-placement-", set())
            )
        except OSError as exc:
            raise ProjectLayoutPlanError(
                "recovery_conflict", "a placing journal coordinate is unreadable"
            ) from exc
        if not evidence:
            return None
        metadata = _orphan_metadata(root, coordination, completed)
        if list(directory_node(base)) != metadata["future_node"]:
            _fail("recovery_conflict", "the placed directory is not the metadata's")
        excluded = _envelope_bound_names(coordination, metadata["plan_identity"])
        frames = _owner_journals(literate, "framework-placement-", excluded)
        catalogs = _owner_journals(literate, "catalog-placement-", excluded)
        if not any(close_evidence(path) for path in frames) and not any(
            _catalog_evidence(path) for path in catalogs
        ):
            return None  # only an envelope's compensated history: row 16
        if len(frames) > 1 or len(catalogs) > 1:
            _orphan_fail("more than one placing journal; the owner chain is ambiguous")
        unbound = [
            name
            for name in _scan(literate)
            if name.startswith(_UNBOUND_ORPHAN_PREFIXES)
        ]
        if unbound:
            _orphan_fail(
                "owner journals whose chain binding cannot be proved without an "
                "envelope: " + ", ".join(".literate/" + name for name in unbound)
            )
        if frames:
            framework = framework_journal_custody(root, frames[0], live=live)
        if catalogs:
            catalog = _catalog_custody(root, catalogs[0], live=live)
        for owner, custody in (("framework", framework), ("catalog", catalog)):
            if custody is None:
                continue
            if (
                _native_or_none(native_node, custody["framework_node"])
                != metadata["future_node"]
            ):
                _orphan_fail(f"the {owner} journal does not continue this placement")
            observed[owner] = {
                "rolled_back": custody["rolled_back"],
                "native_close_records": custody["records"],
            }
        if not any(
            custody and custody["native_close"] for custody in (framework, catalog)
        ):
            _orphan_fail("closing evidence did not decode as a native close")
        # int19 (F-1): placing-schema preflight, read-only, at plan time:
        # before any recovery/compensation payload write and before the
        # renewal partition (recover never enters owner compensation).
        try:
            _placing_preflight(
                {
                    owner: (journals[0], custody)
                    for owner, journals, custody in (
                        ("framework", frames, framework),
                        ("catalog", catalogs, catalog),
                    )
                    if custody is not None
                }
            )
            renewals = _orphan_renewal(
                literate, framework, catalog, root=root, live=live
            )
        except ProjectLayoutPlanError as exc:
            # §7.3 historical compatibility (rev10): ONLY a refusal carrying
            # the read-only legacy classification, on the live placed
            # directory, is offered to the closed historical shapes; anything
            # unclassified re-raises THIS refusal unchanged.
            if _legacy_detail(exc) is None or not live:
                raise
            from literate_ai.adapters.project_layout_historical_recovery import (
                historical_route,
            )

            historical = historical_route(
                root,
                coordination,
                metadata["plan_identity"],
                framework,
                catalog,
                _historical_renewals(literate, framework, catalog, exc),
                exc,
            )
            renewals = {"bound": None, "framework": [], "catalog": []}
        renewal = renewals["bound"]
    else:
        metadata = _orphan_metadata(root, coordination, completed)
    chain = [["metadata", metadata["plan_identity"]]]
    if catalog is not None:
        chain.append(["catalog", catalog["plan_identity"]])
    if framework is not None:
        chain.append(["framework", framework["plan_identity"]])
    if renewal is not None:
        chain.append(["renewal", renewal])
    recoveries = []
    for owner, custody, restores in (
        ("framework", framework, ["source-controls", "source-namespaces", "renewals"]),
        ("catalog", catalog, ["source-namespaces", "renewals"]),
    ):
        if custody is not None:
            recoveries.append(
                {
                    "owner": owner,
                    "plan_identity": custody["plan_identity"],
                    "bound": custody["bound"],
                    "journal_identity": custody["journal_identity"],
                    "restores": restores,
                    # int17 P2: the standalone (witnessed, ``bound`` null)
                    # renewals THIS placing owner recovers and admits as its
                    # residue; identity-bound, stable across rollback.
                    "standalone_renewals": renewals[owner],
                }
            )
    recoveries.append(
        {
            "owner": "metadata",
            "plan_identity": metadata["plan_identity"],
            "journal_identity": metadata["journal_identity"],
            "successor_residue": [row for row in chain if row[0] != "metadata"],
        }
    )
    body = {
        "schema": ORPHAN_RECOVERY_SCHEMA,
        "project": str(root),
        "reason": NATIVE_CLOSE_NOT_FINALIZED if completed else METADATA_NOT_TERMINAL,
        "chain": chain,
        "recoveries": recoveries,
        # §7.1: never called separately; covered by the rows above.
        "delegated": {
            "finalization": "framework/catalog",
            "renewal": "framework/catalog",
        },
    }
    if historical is not None:
        # rev10 §6.7: U binds the owner-issued read-only projection (the
        # projected root view, the transfer/source selection with strict
        # stamps, security and sha256, the join results and Q). The owner
        # rows recover through the SCOPED historical routes (A1; M1-a).
        body["compatibility"] = historical["binding"]
        for row in recoveries:
            row["scope"] = (
                "historical-M1-a" if row["owner"] == "metadata" else "historical-A1"
            )
    # ``observed`` (progress and closing records) is reported, never bound.
    # ``historical`` (the complete read-only projection U's compatibility
    # binding names) is carried for ``--recover`` only, never bound or shown.
    return {
        **body,
        "update_plan_identity": canonical_identity(body).uri,
        "observed": observed,
        **({} if historical is None else {"historical": historical}),
    }


def detect_layout_state(start: Path, *, declared: Sequence[str] = ()) -> LayoutState:
    """Report exactly one §5.1 state; never acquires a lock or writes.

    Recovery discovery takes precedence over provenance: a retained envelope,
    a non-terminal journal or a committed envelope whose archival did not
    finish is reported before any not-derived or legacy decision.
    """
    from literate_ai.adapters.project_layout_migration import (
        ROOT_COORDINATION,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_update_envelope import load_envelope

    selected = Path(start).absolute()
    try:
        snapshot = ProjectConfigurationStore.discover(selected)
    except ProjectError as exc:
        if exc.code == "project.manifest_ambiguous":
            # §7.3: between M4 (root originals restored) and the transfer of
            # the produced copies, BOTH manifests exist by design; an ACTIVE
            # anchored historical recovery still reports its anchored U.
            try:
                historical = _historical_state(selected, layout_coordination(selected))
            except (ProjectLayoutPlanError, OSError, ValueError):
                historical = None
            if historical is not None and historical["active"] is not None:
                recorded = historical["active"]["planned"]["orphan"]
                return LayoutState(
                    RECOVERY_REQUIRED,
                    selected,
                    (recorded["reason"], "historical recovery in progress"),
                    update_plan_identity=recorded["update_plan_identity"],
                    recovery_plan=recorded,
                )
            return LayoutState(BLOCKED, selected, (exc.code,))
        raise
    if snapshot is None:
        found = _probe_transit(selected)
        if found is not None:
            return LayoutState(
                RECOVERY_REQUIRED, found, ("manifest in transit in a layout journal",)
            )
        _fail("project_missing", "no project authority found")
    root = snapshot.root
    context = ProjectConfigurationStore.context(root)
    legacy = context.framework_root == root
    provenance = _provenance(context.framework_root)
    try:
        coordination = layout_coordination(root)
        envelope = load_envelope(coordination, root)
    except ProjectLayoutPlanError as exc:
        if provenance == "absent" and not _exists(root / ROOT_COORDINATION):
            # No coordinate of ours can exist here: framework self-authoring
            # and other non-derived trees (§4.4).
            return LayoutState(NOT_DERIVED, root)
        return LayoutState(BLOCKED, root, (exc.code,))
    if envelope is not None:
        return LayoutState(
            RECOVERY_REQUIRED,
            root,
            (f"update envelope is {envelope['state']}",),
            update_plan_identity=envelope["update_plan_identity"],
        )
    protected = False
    if _exists(coordination.journal):
        # §7.3 historical compatibility (rev10 §3.6): a host-anchored
        # historical recovery for this project decides first. ACTIVE: the
        # user-visible U is the ANCHORED planned identity (stable across
        # progress). PROTECTING: the retained historical metadata journal is
        # U's protected Q, never a pending migration (A3): every Q row is
        # re-validated (I3, read-only) and the root is then classified
        # normally, so a legacy root reports LEGACY with protected retention.
        try:
            historical = _historical_state(root, coordination)
        except ProjectLayoutPlanError as exc:
            return LayoutState(BLOCKED, root, (exc.code,))
        if historical is not None and historical["active"] is not None:
            recorded = historical["active"]["planned"]["orphan"]
            return LayoutState(
                RECOVERY_REQUIRED,
                root,
                (recorded["reason"], "historical recovery in progress"),
                update_plan_identity=recorded["update_plan_identity"],
                recovery_plan=recorded,
            )
        if historical is not None and historical["protecting"]:
            from literate_ai.adapters.project_layout_historical_retention import (
                load_retention,
                rows_unchanged,
            )

            try:
                rows_unchanged(load_retention(root, coordination))
            except (ProjectLayoutPlanError, OSError) as exc:
                code = getattr(exc, "code", "project.layout.retained_member_changed")
                return LayoutState(
                    BLOCKED, root, (code, HISTORICAL_RETENTION_PROTECTED)
                )
            protected = True
    if _exists(coordination.journal) and not protected:
        completed = _exists(coordination.journal / "completed")
        # int15 (row 16, §7.3): owner journals without an envelope. A native
        # close that BEGAN (staging, anchor, published control journal or
        # closed record) is never a PARTIAL continuation: it is
        # recovery-required with the canonical owner-recovery plan whose
        # identity ``--recover --expect-plan`` binds. The row-16 PARTIAL
        # (placed framework, no control-owner record) is unchanged.
        try:
            orphan = orphan_recovery_plan(root, coordination, completed=completed)
        except ProjectLayoutPlanError as exc:
            if not completed:
                return LayoutState(
                    RECOVERY_REQUIRED, root, (METADATA_NOT_TERMINAL, exc.code)
                )
            return LayoutState(
                BLOCKED,
                root,
                (exc.code, NATIVE_CLOSE_NOT_FINALIZED),
                legacy=_legacy_detail(exc),
            )
        if orphan is not None:
            orphan = {
                key: value for key, value in orphan.items() if key != "historical"
            }
            return LayoutState(
                RECOVERY_REQUIRED,
                root,
                (orphan["reason"],),
                update_plan_identity=orphan["update_plan_identity"],
                recovery_plan=orphan,
            )
        return LayoutState(
            PARTIAL, root, ("completed metadata journal without its successors",)
        )
    if not legacy:
        try:
            pending = _pending_root_archival(root, coordination)
        except ProjectLayoutPlanError as exc:
            return LayoutState(BLOCKED, root, (exc.code,))
        if pending is not None:
            return LayoutState(
                RECOVERY_REQUIRED,
                root,
                ("committed update archival is incomplete",),
                update_plan_identity=pending["update_plan_identity"],
            )
    if provenance == "absent":
        if legacy and not _exists(root / ROOT_COORDINATION):
            return LayoutState(NOT_DERIVED, root)
        return LayoutState(BLOCKED, root, ("project.layout.provenance_invalid",))
    if provenance != "derived":
        return LayoutState(BLOCKED, root, ("project.layout.provenance_invalid",))
    if legacy:
        return LayoutState(
            LEGACY, root, (HISTORICAL_RETENTION_PROTECTED,) if protected else ()
        )
    baseline = json.loads((context.framework_root / _INITIALIZATION[1]).read_bytes())
    if protected:
        # A later update on a protecting root (§7.3, DESIGN-AMENDMENT-7.5
        # §3.4): U's exact Q (A4) is retained, never an unknown member;
        # every Q row was re-validated above.
        from literate_ai.adapters.project_layout_historical_retention import (
            load_retention,
        )
        from literate_ai.adapters.project_layout_historical_scope import protecting

        with protecting(load_retention(root, coordination)):
            findings, unknown = audit_root(
                root,
                declared=declared,
                root_literate_is_application=True,
                native_application=baseline.get("profile") == "native",
            )
    else:
        findings, unknown = audit_root(
            root,
            declared=declared,
            root_literate_is_application=True,
            native_application=baseline.get("profile") == "native",
        )
    if unknown:
        return LayoutState(
            BLOCKED, root, ("project.layout.unknown_member",), findings, unknown
        )
    if findings:
        return LayoutState(
            PARTIAL, root, ("framework members remain at the root",), findings
        )
    return LayoutState(
        NATIVE if baseline.get("profile") == "native" else CONTAINED,
        root,
        (HISTORICAL_RETENTION_PROTECTED,) if protected else (),
    )


def _probe_transit(selected: Path) -> Path | None:
    """Find a project whose manifest is inside a metadata journal (§5.1)."""
    from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION

    for candidate in (selected, *selected.parents):
        if _exists(candidate / ROOT_COORDINATION):
            return candidate
        git = candidate / ".git"
        if _exists(git) and git.is_dir():
            if _exists(git / "literate-layout-migration") or _exists(
                git / "literate-layout-update"
            ):
                return candidate
            return None
    return None


# --------------------------------------------------------------------------
# Owner steps


@dataclass(frozen=True, slots=True)
class StepPlan:
    """One owner's plan: identity, public effect closure, private selection."""

    owner: str
    plan_identity: str
    effects: tuple[dict, ...]
    applicable: bool = True
    blockers: tuple[dict, ...] = ()
    private: Any = field(default=None, compare=False)
    # The owner's ISSUED predecessor fact (S6): read-only, source-current,
    # consumed only by a registered successor's ``plan_after``.
    predecessor: Any = field(default=None, compare=False)
    # Releases the genuine selection custody behind ``predecessor``; owned by
    # the composer's planning context (``planned_steps``), never by the step.
    close: Any = field(default=None, compare=False)
    # A PLAN fact (content-4 spec): rows ``{path, owner, reason,
    # renewal_command}`` (all non-empty str) the owner leaves pending
    # qualification. Passed by keyword; aggregated by the composer after its
    # fixed rows, in step order, so it is surfaced by the public plan and
    # result and bound into ``update_plan_identity`` through the closure.
    pending_qualification: tuple[dict, ...] = ()
    # RETAINED-IN-PLACE rows (design §3.3 / §5.6 ``retained_in_place``): root
    # coordinates THIS owner proves stay at the application root, never
    # edited: ``{kind: "retain", path, owner, role, proof, identity, mode,
    # contained_coordinate}``. Bound into the closure (non-empty only), so a
    # byte/mode change between plan and apply is a stale plan.
    retained: tuple[dict, ...] = ()

    @property
    def closure(self) -> str:
        value = {
            "owner": self.owner,
            "plan_identity": self.plan_identity,
            "effects": list(self.effects),
        }
        # Only a non-empty channel enters the closure, so every existing
        # owner closure (and envelope binding) is byte-identical.
        if self.pending_qualification:
            value["pending_qualification"] = list(self.pending_qualification)
        if self.retained:
            value["retained"] = list(self.retained)
        return canonical_identity(value).uri

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "plan_identity": self.plan_identity,
            "closure": self.closure,
            "applicable": self.applicable,
            "effects": list(self.effects),
            "blockers": list(self.blockers),
            "pending_qualification": list(self.pending_qualification),
            **({"retained": list(self.retained)} if self.retained else {}),
        }


class OwnerStep:
    """The internal entrypoints one owner exposes to the composer.

    ``plan`` is read-only. ``apply`` writes the owner's own journal and
    terminal marker. ``applied`` reports from the owner's journal whether it
    wrote. ``compensate`` calls the owner's own recovery. ``archive`` runs
    only after the envelope is committed.
    """

    name = "owner"
    # A SUCCESSOR plans against the issued predecessor of earlier steps
    # (``plan_after``) and applies through ``apply_bound`` after them.
    successor = False

    def plan(self, root: Path, decisions: dict) -> StepPlan:  # pragma: no cover
        raise NotImplementedError

    def binds_local_edits(self, plan: StepPlan):
        """P2-local conditional admission (content §5 b): the coordinates for
        which THIS step's plan (``plan``, bound into its own plan identity)
        holds the content owner's three-way disposition (local-only,
        mergeable or conflict) computed against the SAME issued predecessor
        chain, as ``{path: "local-only" | "mergeable" | "conflict"}`` (the
        no-write ``local-only`` too, explicitly). Only a step planned AFTER
        the framework step counts. Default: binds nothing, so a P2-local
        placement stays a typed blocker."""
        return MappingProxyType({})

    def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
        return self.plan(root, decisions)

    def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
        raise NotImplementedError

    def apply(self, root: Path, plan: StepPlan, decisions: dict) -> dict:
        raise NotImplementedError

    def applied(self, root: Path, plan_identity: str) -> bool:
        raise NotImplementedError

    def compensate(self, root: Path, plan_identity: str) -> dict:
        raise NotImplementedError

    def compensate_after(
        self, root: Path, plan_identity: str, successors: tuple
    ) -> dict:
        """Compensate knowing the LATER steps ``(owner, plan identity)``,
        already compensated in reverse order (their retained residue may lie
        inside this owner's effects). Default: the plain owner recovery."""
        return self.compensate(root, plan_identity)

    def archive(self, root: Path, plan_identity: str) -> dict:
        raise NotImplementedError

    def contained_after(self) -> bool:
        """Whether the canonical manifest is contained after this step."""
        return False


def _completed_predecessor(root: Path, custody: dict):
    """The metadata owner ISSUES, through the same predecessor registry as a
    fresh plan, an APPLIED link for its COMPLETED native placement: no
    prospective effect, bound to the completed journal's own plan identity,
    the live root node and the contained snapshot/context. Its currentness is
    the ORIGINAL owner's full completed custody (canonical journal, intent
    bytes, journal/litai/created-directory nodes, every retired original and
    after-image by recorded node/bytes/mode) re-proved EQUAL, plus the same
    project authority bytes and context."""
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_migration import (
        completed_metadata_placement,
    )
    from literate_ai.adapters.project_layout_predecessor import issue_predecessor

    snapshot = ProjectConfigurationStore.discover(root)
    if snapshot is None or snapshot.root != root:
        _fail("predecessor_invalid", "completed placement lost its project")
    live = ProjectConfigurationStore.context(root)
    if live.framework_root != root / "litai" or live.directory_binding is None:
        _fail("predecessor_invalid", "completed placement is not contained")
    # The chain's context convention (every issued link): the framework root
    # with NO live binding; observers take the live binding only through this
    # link's currentness (``live`` re-proved equal below).
    from literate_ai.projects import ProjectContext

    context = ProjectContext(root, live.framework_root, None)
    expected = dict(custody)
    root_node = tuple(directory_node(root))

    def current():
        if completed_metadata_placement(root) != expected:
            _fail("plan_stale", "the completed metadata placement changed")
        again = ProjectConfigurationStore.discover(root)
        if (
            again is None
            or again.content != snapshot.content
            or ProjectConfigurationStore.context(root) != live
            or tuple(directory_node(root)) != root_node
        ):
            _fail("plan_stale", "the completed placement's project changed")

    current()
    return issue_predecessor(
        owner="metadata",
        plan_identity=custody["plan_identity"],
        root=root,
        root_node=root_node,
        created={},
        contents={},
        renamed={},
        removed={},
        snapshot=snapshot,
        context=context,
        current=current,
        applied=True,
    )


class MetadataStep(OwnerStep):
    """The metadata owner (``project_layout_migration``), proof P1/P6/D."""

    name = "metadata"

    def plan(self, root: Path, decisions: dict) -> StepPlan:
        from literate_ai.adapters.project_layout_migration import (
            plan_legacy_layout_migration,
        )

        already = self._already_applied(root, decisions)
        if already is not None:
            return already
        plan = plan_legacy_layout_migration(
            root,
            tuple(decisions.get("rewrite_reference", ())),
            place_forward_skills=False,
        )
        effects = [
            {
                "kind": "move",
                "path": path,
                "to": "litai/" + path,
                "before": row["from"],
                "after": row["to"],
                "mode": row["mode"],
                "proof": "P1",
            }
            for path, row in sorted(plan["move"].items())
        ]
        effects.extend(
            {
                "kind": "edit",
                "path": path,
                "before": row["from"],
                "after": row["to"],
                "mode": row["mode"],
                "proof": "D",
            }
            for path, row in sorted(plan["reference_edits"].items())
        )
        blockers = tuple(
            {
                "code": "project.layout.reference_authority",
                "path": row["path"],
                "line": row["line"],
                "decision": "--rewrite-reference",
            }
            for row in plan["blocked_references"]
        )
        issued = None
        if plan["applicable"]:
            from literate_ai.adapters.project_layout_predecessor import (
                metadata_predecessor,
            )

            issued, issued_plan = metadata_predecessor(
                root, tuple(decisions.get("rewrite_reference", ()))
            )
            if issued_plan["plan_identity"] != plan["plan_identity"]:
                _fail("plan_stale", "metadata inputs changed while planning")
        return StepPlan(
            self.name,
            plan["plan_identity"],
            tuple(effects),
            plan["applicable"],
            blockers,
            plan,
            issued,
        )

    def _already_applied(self, root: Path, decisions: dict) -> StepPlan | None:
        """PARTIAL continuation (design §4.2 / §5.1, acceptance row 16): the
        ORIGINAL metadata owner's already-applied, CURRENT placement, issued as
        a typed no-op: its identity IS the completed journal's own plan
        identity (canonical decoder custody), never a new receipt or stamp.
        Only for an already-contained root WITH a completed journal; a
        non-terminal journal or envelope is RECOVERY_REQUIRED (``update
        --recover``), detected before any plan."""
        from literate_ai.adapters.project_layout_migration import (
            completed_metadata_placement,
        )

        if ProjectConfigurationStore.context(Path(root)).framework_root == Path(root):
            return None
        custody = completed_metadata_placement(Path(root))
        if custody is None:
            return None
        if decisions.get("rewrite_reference"):
            _fail(
                "decision_not_applicable",
                "reference decisions belong to the metadata placement already applied",
            )
        effect = {
            "kind": "already-applied",
            "path": "litai",
            "journal": custody["journal_identity"],
            "moved": custody["moved"],
            "proof": "P1-journal",
        }
        return StepPlan(
            self.name,
            custody["plan_identity"],
            (effect,),
            True,
            (),
            {"already_applied": custody, "move": {}, "held": []},
            _completed_predecessor(Path(root), custody),
        )

    def apply(self, root: Path, plan: StepPlan, decisions: dict) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        private = plan.private if isinstance(plan.private, dict) else {}
        if "already_applied" in private:
            # Re-proved, never re-applied: the same custody must still hold.
            current = self._already_applied(Path(root), decisions)
            if current is None or current.closure != plan.closure:
                _fail("closure_changed", "the completed metadata placement changed")
            return {"owner": self.name, "status": "already-applied"}
        return apply_legacy_layout_migration(
            root,
            plan.plan_identity,
            acknowledge=True,
            references=tuple(decisions.get("rewrite_reference", ())),
            place_forward_skills=False,
        )

    def applied(self, root: Path, plan_identity: str) -> bool:
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            layout_coordination,
            protected_coordination,
        )

        coordination = layout_coordination(root)
        # A3 (§7.3): on a protecting root THIS plan's journal is at its own
        # coordinate beside the retained singleton (unchanged elsewhere).
        coordination, _retention = protected_coordination(
            Path(root), coordination, plan_identity
        )
        if not _exists(coordination.journal):
            return False
        _load_journal(coordination, plan_identity)
        return True

    def compensate(self, root: Path, plan_identity: str) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            recover_legacy_layout_migration,
        )

        return recover_legacy_layout_migration(root, plan_identity, acknowledge=True)

    def protected_names(self, root: Path, plan_identity: str) -> dict:
        """§7.3 rev4 §4: V's names in protected directories, decoded from
        THIS plan's own member placement record (protecting roots only)."""
        from literate_ai.adapters.project_layout_migration import (
            layout_coordination,
            protected_member_names,
        )

        return protected_member_names(
            Path(root), layout_coordination(Path(root)), plan_identity
        )

    def compensate_after(
        self, root: Path, plan_identity: str, successors: tuple
    ) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            recover_legacy_layout_migration,
        )

        # G8 / design §7.2: the successors' retained residue in litai/ is
        # admitted only by their own canonical decoders (recorded nodes).
        return recover_legacy_layout_migration(
            root, plan_identity, acknowledge=True, successor_journals=successors
        )

    def archive(self, root: Path, plan_identity: str) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            archive_completed_migration,
        )

        return archive_completed_migration(root, plan_identity)

    def contained_after(self) -> bool:
        return True


# Owners whose predecessor-bound planning entrypoint (design §5.2, slice S6)
# is not available yet. Their remaining legacy members are typed blockers.
# Empty since the renewal integration merge registered the renewal step;
# ``_pending_owner_blockers`` stays for an explicit step tuple that omits a
# registered owner.
PENDING_OWNERS: tuple[str, ...] = ()
_RENEWAL_REGISTERED = True


def _owner_covered(planned: Sequence[StepPlan]) -> set[str]:
    """Coordinates a registered successor owner's OWN plan covers (its effect
    or typed blocker rows), e.g. the output/config owner's ``_build``,
    ``generated``, ``logs``, CodeGraph state and idle locks; never a name
    list held by the composer."""
    covered = set()
    for item in planned[1:]:
        for row in (*item.effects, *item.blockers):
            path = row.get("path") if isinstance(row, dict) else None
            if type(path) is str:
                covered.add(path)
        covered.update(_closed_coordination(item))
    return covered


def _closed_coordination(item: StepPlan) -> set[str]:
    """int12: the finalization owner's EXACT bound source coordination members
    (its issued, applicable closure statement's ``source-namespace`` rows).
    Only the listed files directly inside the row's own namespace count: a
    foreign or extra coordination file there stays owner-pending (no name
    pattern, no namespace prefix)."""
    from literate_ai.adapters.project_layout_finalization_step import (
        OWNER as FINALIZATION,
    )

    if item.owner != FINALIZATION or not item.applicable or item.blockers:
        return set()
    paths = set()
    for statement in item.effects:
        if not isinstance(statement, dict) or type(statement.get("effects")) not in (
            list,
            tuple,
        ):
            continue
        for row in statement["effects"]:
            if not isinstance(row, dict) or row.get("kind") != "source-namespace":
                continue
            source = row.get("path")
            members = row.get("coordination")
            if type(source) is not str or type(members) not in (list, tuple):
                continue
            for path in members:
                if (
                    type(path) is str
                    and path.startswith(source + "/")
                    and "/" not in path[len(source) + 1 :]
                ):
                    paths.add(path)
    return paths


def _owner_retained(planned: Sequence[StepPlan]) -> dict[str, dict]:
    """Root coordinates a registered successor owner's OWN plan retains in
    place (its ``retained`` rows); a coordinate retained twice is ambiguous
    and covers nothing."""
    rows: dict[str, dict] = {}
    duplicated = set()
    for item in planned[1:]:
        for row in item.retained:
            path = row.get("path") if isinstance(row, dict) else None
            if type(path) is not str:
                continue
            if path in rows:
                duplicated.add(path)
            rows[path] = row
    return {path: row for path, row in rows.items() if path not in duplicated}


def _pending_owner_blockers(
    metadata: StepPlan,
    covered: frozenset[str] = frozenset(),
    retained: dict | None = None,
) -> tuple[dict, ...]:
    """Every observed framework member no registered owner plans.

    A ``retained`` row covers a held member only when it names the SAME
    observed bytes and mode the metadata owner held (no name coverage)."""
    if metadata.private is None:
        return ()
    retained = retained or {}
    moved = set(metadata.private["move"])
    held = metadata.private.get("held", [])
    rows = []
    for row in held:
        if row["path"] in moved or row["role"] in {"application"}:
            continue
        kept = retained.get(row["path"])
        if (
            kept is not None
            and kept.get("identity") == row.get("identity")
            and kept.get("mode") == row.get("mode")
        ):
            continue
        if any(
            row["path"] == path or row["path"].startswith(path + "/")
            for path in covered
        ):
            continue
        rows.append(
            {
                "code": "project.layout.owner_planning_pending",
                "path": row["path"],
                "role": row["role"],
                "owners": list(PENDING_OWNERS),
            }
        )
    return tuple(rows)


@contextmanager
def planned_steps(root: Path, decisions: dict, selected: Sequence[OwnerStep]):
    """Plan ``selected`` in order; every issued predecessor stays LIVE (its
    owner's genuine selection custody held) for the whole planning chain, and
    is released in reverse order when the context ends or aborts."""
    planned: list[StepPlan] = []
    try:
        for step in selected:
            planned.append(
                step.plan_after(root, decisions, tuple(planned))
                if step.successor
                else step.plan(root, decisions)
            )
        yield tuple(planned)
    finally:
        for item in reversed(planned):
            if item.close is not None:
                item.close()


def default_steps() -> tuple[OwnerStep, ...]:
    from literate_ai.adapters.project_layout_catalog_step import catalog_step

    # S6 (approved order, design §5.2): the catalog owner plans against P_meta
    # (the canonical no-op when it continues nothing, else it issues P_cat),
    # the framework owner against the latest issued predecessor; both apply
    # natively after the metadata step (renewal successor once registered).
    # S8: the output/config owner after them; its plan is closure-equal across
    # the manifest move (S8-OWNER-CONTRACT.md).
    # Finalization (design §5.2 order 5) closes the Component source
    # namespaces the catalog/framework intents leave, after renewal.
    # Content (design §5.2 step 7) plans against the latest issued predecessor
    # and applies through its own journal (G7), before the maintenance index.
    from literate_ai.adapters.project_layout_content_step import content_step
    from literate_ai.adapters.project_layout_finalization_step import (
        finalization_step,
    )
    from literate_ai.adapters.project_layout_framework_step import framework_step
    from literate_ai.adapters.project_layout_output_owner import output_config_step
    from literate_ai.adapters.project_layout_source_intelligence_step import (
        source_intelligence_step,
    )

    renewal: tuple[OwnerStep, ...] = ()
    if _RENEWAL_REGISTERED:
        from literate_ai.adapters.project_layout_renewal_step import renewal_step

        renewal = (renewal_step(),)
    return (
        MetadataStep(),
        catalog_step(),
        framework_step(),
        *renewal,
        finalization_step(),
        output_config_step(),
        content_step(),
        # C2: REQUIRED project-maintenance source intelligence, after content
        # (it indexes the final tree); the canonical no-op for none/off/
        # preferred policies.
        source_intelligence_step(),
    )


# --------------------------------------------------------------------------
# Plan


# C2 issuer custody (mirrors core-13 "CORE ISSUER CUSTODY", 80be075ba): the
# source-intelligence delegation is issued only from objects THIS composer
# issued, registered by object identity, never from caller data.


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class PlanningCustody:
    """The composer's LIVE planning chain (registered only while
    ``_plan_update_layout`` plans; retired when planning ends)."""

    root: Path
    selected: tuple


_LIVE_PLANNING: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
# The ROOT each issued update plan was planned for (composer-recorded at
# issue, keyed by the issued object's identity; removes only its own entry).
_ISSUED_ROOTS: dict[int, tuple] = {}


def require_live_planning(custody) -> PlanningCustody:
    if type(custody) is not PlanningCustody or _LIVE_PLANNING.get(custody) != (
        custody.root,
        custody.selected,
    ):
        _fail("issuer_custody_invalid", "not the composer's live planning chain")
    return custody


def issued_update_plan_root(issued) -> Path:
    """The project root the composer recorded when it issued ``issued``."""
    row = _ISSUED_ROOTS.get(id(issued))
    if row is None or row[0]() is not issued:
        _fail("issuer_custody_invalid", "no composer-recorded root for this plan")
    return row[1]


def plan_update_layout(
    start: Path,
    decisions: dict | None = None,
    *,
    steps: Sequence[OwnerStep] | None = None,
    state: LayoutState | None = None,
    content: dict | None = None,
) -> dict[str, Any]:
    """Return the combined, owner-planned layout closure (read-only).

    ``content`` carries the existing content-update choices (conflict
    resolutions, take-upstream/keep-local, adopt-added, parent follow and
    provider inputs) so that the ONE public ``update_plan_identity`` binds
    them together with the layout closure.
    """
    plan, _issued = _plan_update_layout(
        start, decisions, steps=steps, state=state, content=content
    )
    return plan


# The composer's ISSUED update plans (identity registry, never a value): the
# only custody from which a P2-local authorization can be issued.
_ISSUED_UPDATE_PLANS: dict[int, weakref.ref] = {}


@dataclass(frozen=True, slots=True, weakref_slot=True)
class IssuedUpdatePlan:
    """The composer's own whole-plan custody: the exact step objects, their
    exact StepPlans and each closure as bound into ``update_plan_identity``,
    plus the P2-local dispositions that identity binds. Created only by the
    composer's planning (registered by object identity); a constructed or
    copied instance is not issued."""

    update_plan_identity: str
    selected: tuple
    planned: tuple
    closures: tuple
    local_edit_dispositions: MappingProxyType


def require_issued_update_plan(value) -> IssuedUpdatePlan:
    """Registry-checked custody; every StepPlan closure is recomputed and must
    equal the closure the update plan identity bound (no later mutation)."""
    issued = _ISSUED_UPDATE_PLANS.get(id(value))
    if (
        type(value) is not IssuedUpdatePlan
        or issued is None
        or issued() is not value
        or len(value.selected) != len(value.planned)
        or len(value.planned) != len(value.closures)
        or any(
            item.closure != closure
            for item, closure in zip(value.planned, value.closures, strict=True)
        )
    ):
        _fail(
            "local_edit_binding_invalid",
            "not the composer's issued update plan custody",
        )
    return value


def _plan_update_layout(
    start: Path,
    decisions: dict | None = None,
    *,
    steps: Sequence[OwnerStep] | None = None,
    state: LayoutState | None = None,
    content: dict | None = None,
) -> tuple[dict[str, Any], IssuedUpdatePlan | None]:
    """``plan_update_layout`` plus the composer's issued custody (LEGACY or
    PARTIAL only; else ``None``)."""
    decisions = dict(decisions or {})
    content = dict(content or {})
    state = detect_layout_state(start) if state is None else state
    root = state.root
    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "state": state.state,
        "reasons": list(state.reasons),
        "steps": [],
        "blockers": [],
        "decisions": {key: sorted(value) for key, value in sorted(decisions.items())},
        "content_decisions": {key: content[key] for key in sorted(content)},
        "pending_qualification": [],
        "writes": False,
        "qualification": False,
    }
    selected, planned = (), []
    if state.state in {LEGACY, PARTIAL}:
        from literate_ai.adapters.project_layout_source_intelligence_step import (
            offer_source_intelligence_delegation,
            source_intelligence_requirements,
        )

        selected = tuple(default_steps() if steps is None else steps)
        planning = PlanningCustody(Path(root), selected)
        _LIVE_PLANNING[planning] = (planning.root, planning.selected)
        try:
            with ExitStack() as offered:
                # C2: the REQUIRED source-intelligence offer, issued only
                # from this LIVE planning chain for its registered owner
                # step (last); its claims are bound below.
                offer = offer_source_intelligence_delegation(planning)
                delegation = None if offer is None else offered.enter_context(offer)
                with planned_steps(root, decisions, selected) as planned:
                    planned = list(planned)
        finally:
            _LIVE_PLANNING.pop(planning, None)
        plan["steps"] = [item.to_dict() for item in planned]
        blockers = [row for item in planned for row in item.blockers]
        blockers.extend(source_intelligence_requirements(delegation, selected, planned))
        local_blockers, plan["local_edit_dispositions"] = _local_edit_requirements(
            selected, planned
        )
        blockers.extend(local_blockers)
        blockers.extend(_successor_consumer_requirements(planned))
        blockers.extend(_catalog_replacement_requirements(planned))
        if steps is None and state.state == LEGACY:
            blockers.extend(
                _pending_owner_blockers(
                    planned[0],
                    frozenset(_owner_covered(planned)),
                    _owner_retained(planned),
                )
            )
        elif steps is None:
            # PARTIAL (design §5.1): no unconditional stub. The metadata owner
            # issued its already-applied predecessor (or refused typed); each
            # successor's OWN plan or typed refusal is in ``blockers`` above.
            # Only a remaining root finding NO owner plans is pending.
            covered = _owner_covered(planned)
            blockers.extend(
                {
                    "code": "project.layout.owner_planning_pending",
                    "path": path,
                    "owners": list(PENDING_OWNERS),
                }
                for path in state.findings
                if not any(
                    path == item or path.startswith(item + "/") for item in covered
                )
            )
        blockers.extend(_platform_path_blockers(root, plan["steps"]))
        plan["blockers"] = blockers
        plan["pending_qualification"] = [
            {
                "path": "litai/verification/current.json",
                "owner": "test receipt",
                "reason": "path-bound receipt moves as history; never re-signed",
                "renewal_command": "litai project test-receipt",
            },
            {
                "path": "litai/SKILL.md",
                "owner": "documentation authority",
                "reason": "authority review marker becomes pending",
                "renewal_command": "litai project documentation-review --record",
            },
            *_step_pending_qualification(planned),
        ]
        retained_rows = [row for item in planned for row in item.retained]
        if retained_rows:
            plan["retained_in_place"] = retained_rows
        plan["applicable"] = (
            bool(planned) and not blockers and all(item.applicable for item in planned)
        )
    else:
        plan["applicable"] = False
    plan["project_id"] = _project_id(root)
    if HISTORICAL_RETENTION_PROTECTED in state.reasons:
        # §7.3 rev10 §3.6: V binds d(U) and U's anchor identities (the
        # protecting records in the host state root), never project data.
        plan["historical_protects"] = _historical_protection(root).binding()
    plan["update_plan_identity"] = canonical_identity(
        {
            "steps": [
                {"owner": row["owner"], "closure": row["closure"]}
                for row in plan["steps"]
            ],
            "decisions": plan["decisions"],
            "content_decisions": plan["content_decisions"],
            "state": plan["state"],
            "project_id": plan["project_id"],
            "blockers": plan["blockers"],
            # Bound only when present: every other identity is unchanged.
            **(
                {"local_edit_dispositions": plan["local_edit_dispositions"]}
                if plan.get("local_edit_dispositions")
                else {}
            ),
            **(
                {"historical_protects": plan["historical_protects"]}
                if "historical_protects" in plan
                else {}
            ),
        }
    ).uri
    if state.state not in {LEGACY, PARTIAL}:
        return plan, None
    issued = IssuedUpdatePlan(
        plan["update_plan_identity"],
        selected,
        tuple(planned),
        tuple(item.closure for item in planned),
        MappingProxyType(
            {
                path: MappingProxyType(dict(row))
                for path, row in plan.get("local_edit_dispositions", {}).items()
            }
        ),
    )
    key = id(issued)

    def _drop(ref, key=key):
        # Captures only the key; removes only its OWN entry.
        if _ISSUED_UPDATE_PLANS.get(key) is ref:
            del _ISSUED_UPDATE_PLANS[key]

    _ISSUED_UPDATE_PLANS[key] = weakref.ref(issued, _drop)

    def _drop_root(ref, key=key):
        if _ISSUED_ROOTS.get(key, (None,))[0] is ref:
            del _ISSUED_ROOTS[key]

    _ISSUED_ROOTS[key] = (weakref.ref(issued, _drop_root), Path(root))
    return plan, issued


_PENDING_KEYS = ("owner", "path", "reason", "renewal_command")


def _local_edit_requirements(selected, planned):
    """P2-local conditional admission (content §5 b).

    REQUIRED coordinates come from the PLANNED side alone (every framework
    placement row owned ``local-edit-framework-file``). Each must be bound by
    exactly one step planned AFTER it whose ``binds_local_edits`` returns an
    explicit disposition (``local-only`` included). A step/plan pairing
    mismatch refuses typed; it never grants. Returns (blockers,
    dispositions)."""
    from literate_ai.adapters.project_layout_local_edit import DISPOSITIONS

    required = {}
    for index, item in enumerate(planned):
        for effect in item.effects:
            row = effect.get("row") if type(effect) is dict else None
            if (
                effect.get("kind") == "placements"
                and type(row) is dict
                and row.get("owner") == "local-edit-framework-file"
            ):
                required.setdefault(effect["path"], index)
    if not required:
        return [], {}
    if len(selected) != len(planned) or any(
        step.name != item.owner for step, item in zip(selected, planned, strict=True)
    ):
        _fail("local_edit_binding_invalid", "composer step/plan pairing differs")
    bound = {}
    for index, (step, item) in enumerate(zip(selected, planned, strict=True)):
        mine = step.binds_local_edits(item)
        if type(mine) not in (dict, MappingProxyType):
            _fail("local_edit_binding_invalid", f"{step.name}: not a mapping")
        for path, disposition in mine.items():
            if type(path) is not str or disposition not in DISPOSITIONS:
                _fail(
                    "local_edit_binding_invalid",
                    f"{step.name}: malformed local edit disposition",
                )
            if path not in required or index <= required[path]:
                continue
            if path in bound:
                _fail("local_edit_binding_invalid", f"two dispositions for {path}")
            bound[path] = {
                "disposition": disposition,
                "owner": item.owner,
                "plan_identity": item.plan_identity,
            }
    blockers = [
        {
            "code": "project.layout.local_edit_disposition_pending",
            "path": path,
            "owner": "content",
            "owners": ["content"],
            "reason": (
                "locally edited framework file (P2-local) needs the content "
                "owner's three-way disposition before it can move"
            ),
        }
        for path in sorted(required)
        if path not in bound
    ]
    return blockers, dict(sorted(bound.items()))


def _successor_consumer_requirements(planned) -> list[dict]:
    """S1b: every bound successor consumer the framework owner recorded
    (``{kind: successor-consumer, path, identity}``) must be RETIRED by
    exactly one LATER content step effect naming the same path, ``before`` ==
    that exact identity and ``after`` None. Anything else (no retirement, a
    rewrite instead of a retirement, other bytes, an earlier step, two
    retirements) is a typed blocker; it never grants. Shared by plan and
    apply (``_plan_update_layout``), so the closure binds it."""
    from literate_ai.adapters.project_layout_framework_step import (
        SUCCESSOR_CONSUMER,
    )

    blockers = []
    for index, item in enumerate(planned):
        for effect in item.effects:
            if type(effect) is not dict or effect.get("kind") != SUCCESSOR_CONSUMER:
                continue
            if item.owner != "framework":
                _fail(
                    "closure_changed",
                    f"{item.owner}: successor consumer row from a foreign owner",
                )
            path, identity = effect.get("path"), effect.get("identity")
            retiring = [
                later
                for later in planned[index + 1 :]
                for row in later.effects
                if later.owner == "content"
                and type(row) is dict
                and row.get("path") == path
                and set(row) == {"path", "before", "after", "proof"}
                and row.get("proof") == "content"
                and row.get("before") == identity
                and row.get("after") is None
            ]
            if len(retiring) != 1:
                blockers.append(
                    {
                        "code": "project.layout.successor_consumer_unretired",
                        "path": path,
                        "owner": "framework",
                        "owners": ["content"],
                        "identity": identity,
                        "reason": (
                            "resident consumer of a moved framework coordinate "
                            "is not retired by the content owner with exactly "
                            "these bytes in this update"
                        ),
                    }
                )
    return blockers


def _catalog_replacement_requirements(planned) -> list[dict]:
    """S1a: every reviewed catalog replacement row the CATALOG owner bound
    (``{kind: catalog-replacement, path, before, after, ...}``) must be
    written by exactly one LATER content effect with the same path, ``before``
    and ``after`` and proof ``catalog-replacement``, with the content owner's
    provenance write in the same list; and every content replacement effect
    must be bound by such a catalog row (no naked replacement). Anything else
    is a typed blocker; it never grants. Shared by plan and apply."""
    from literate_ai.adapters.project_layout_catalog_replacement import KIND

    blockers, bound = [], {}
    for index, item in enumerate(planned):
        for effect in item.effects:
            if type(effect) is not dict or effect.get("kind") != KIND:
                continue
            if item.owner != "catalog" or effect.get("path") in bound:
                _fail(
                    "closure_changed",
                    f"{item.owner}: catalog replacement row from a foreign owner",
                )
            bound[effect.get("path")] = (index, effect)
    written = [
        (index, row)
        for index, item in enumerate(planned)
        if item.owner == "content"
        for row in item.effects
        if type(row) is dict and row.get("proof") == "catalog-replacement"
    ]
    for path, (index, effect) in bound.items():
        matches = [
            row
            for later, row in written
            if later > index
            and row.get("path") == path
            and set(row) <= {"path", "before", "after", "proof", "mode"}
            and row.get("before") == effect.get("before")
            and row.get("after") == effect.get("after")
        ]
        provenance = [
            row
            for later_index, item in enumerate(planned)
            if later_index > index and item.owner == "content"
            for row in item.effects
            if type(row) is dict and row.get("proof") == "provenance"
        ]
        if len(matches) != 1 or not provenance:
            blockers.append(
                {
                    "code": "project.layout.catalog_replacement_unwritten",
                    "path": path,
                    "owner": "catalog",
                    "owners": ["content"],
                    "identity": effect.get("after"),
                    "reason": (
                        "the reviewed catalog replacement is not written by the "
                        "content owner with exactly these bytes and provenance "
                        "in this update"
                    ),
                }
            )
    for _index, row in written:
        if row.get("path") not in bound:
            blockers.append(
                {
                    "code": "project.layout.catalog_replacement_unbound",
                    "path": row.get("path"),
                    "owner": "content",
                    "owners": ["catalog"],
                    "identity": row.get("after"),
                    "reason": "content replacement without a catalog-bound row",
                }
            )
    return blockers


def _step_pending_qualification(planned) -> list[dict]:
    """Each planned step's pending rows, in step order, shape-validated.

    No dedupe by name and no filtering: a malformed row refuses typed
    (``project.layout.pending_qualification_invalid``) rather than being
    dropped, because a dropped pending would be a silent qualification."""
    rows = []
    for item in planned:
        value = item.pending_qualification
        if type(value) is not tuple:
            _fail("pending_qualification_invalid", f"{item.owner}: not a tuple")
        for row in value:
            if (
                type(row) is not dict
                or tuple(sorted(row)) != _PENDING_KEYS
                or any(type(row[key]) is not str or not row[key] for key in row)
            ):
                _fail(
                    "pending_qualification_invalid",
                    f"{item.owner}: malformed pending qualification row",
                )
            rows.append(dict(row))
    return rows


def _platform_path_blockers(root: Path, steps: list[dict]) -> list[dict]:
    """Windows path preflight ONCE over the whole effect closure (§5.5).

    Covers every effect source and target plus the project-scoped journal,
    envelope and history coordinates. The owner is the Windows path module
    (slice S4); until that branch is merged this seam reports nothing.
    """
    try:
        from literate_ai.adapters.project_layout_windows_paths import (
            windows_layout_path_blockers,
        )
    except ImportError:
        return []
    from literate_ai.adapters.project_layout_migration import (
        HISTORY,
        ROOT_COORDINATION,
    )

    coordinates = {
        value
        for row in steps
        for effect in row["effects"]
        for value in (effect.get("path"), effect.get("to"))
        if isinstance(value, str)
    }
    digest = "0" * 64
    coordinates.update(
        {
            f"{ROOT_COORDINATION}/journal/intent.json",
            f"{ROOT_COORDINATION}/update/envelope.json",
            f"{HISTORY}/metadata-placement-{digest}/intent.json",
            f"{HISTORY}/root-coordination-{digest}/rolled-back-{'9' * 20}/intent.json",
            f"{HISTORY}/update-{digest}/envelope.json",
        }
    )
    return [
        {"code": row["code"], "path": row["path"], "reason": row["reason"]}
        for row in windows_layout_path_blockers(root, sorted(coordinates))
    ]


def _project_id(root: Path) -> str | None:
    snapshot = ProjectConfigurationStore.discover(root)
    return None if snapshot is None else snapshot.definition.project_id


# --------------------------------------------------------------------------
# Apply, compensation and recovery


class _Refusal(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _lifecycle_coordinate(root: Path, framework: Path) -> Path:
    identity = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
    return framework / ".litai-locks" / identity / "lifecycle.lock"


def _held_root_coordination(root: Path) -> tuple[str, ...]:
    # L1's lease file at a non-Git root and L2-legacy are held by the composer
    # through the audit; their owners retire them after release.
    return (".literate-layout.write.lock", ".litai-locks")


def _active_root_coordination(root: Path, coordination, envelope) -> tuple[str, ...]:
    """The project-scoped root coordinate (no-Git / subproject, design §4.3)
    while it holds THIS live envelope: excluded from the in-envelope audit
    only after the ONE envelope decoder proves it is this envelope (identity);
    it is archived under ``litai/`` after commit and the post-commit audit
    counts it with no exclusion. Anything else (a foreign or stale envelope,
    a Git admin coordinate) is not excluded."""
    from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION
    from literate_ai.adapters.project_layout_update_envelope import load_envelope

    if (
        not coordination.project_scoped
        or coordination.container != root / ROOT_COORDINATION
    ):
        return ()
    live = load_envelope(coordination, root)
    if live is None or live.get("identity") != envelope.get("identity"):
        return ()
    return (ROOT_COORDINATION,)


def apply_update_layout(
    start: Path,
    expected: str,
    decisions: dict | None = None,
    *,
    steps: Sequence[OwnerStep] | None = None,
    after_step: Callable[[str], None] | None = None,
    audit: Callable[..., tuple[str, ...]] = containment_audit,
    content: dict | None = None,
) -> dict[str, Any]:
    """Execute the bound plan as one envelope; any failure compensates.

    ``steps``, ``after_step`` and ``audit`` are internal composition seams
    (tests inject owners, crash points and audit outcomes); public callers use
    the defaults.
    """
    from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate
    from literate_ai.adapters.project_layout_migration import (
        _claim_container,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        mark_envelope,
        publish_envelope,
    )

    decisions = dict(decisions or {})
    selected = tuple(default_steps() if steps is None else steps)
    state = detect_layout_state(start)
    root = state.root
    from literate_ai._lock_order import enforced

    with ExitStack() as locks:
        # S7 (design §8.3): the global order is ENFORCED for every owner and
        # compensation inside this envelope (typed bounded refusal).
        locks.enter_context(enforced())
        locks.enter_context(ProjectConfigurationStore.layout_lock(root))  # L1
        # Core-16: the L2-legacy coordinates THIS envelope creates, each with
        # a creating witness (directories: core-15's witnessed stage then an
        # exclusive publish; the lock file: O_CREAT|O_EXCL, receipt from the
        # creating descriptor), bound to the descriptor the owner then holds.
        created, receipt = _create_lifecycle_coordinate(root)
        try:
            owner = locks.enter_context(  # L2-legacy (borrowed by metadata)
                hold_lifecycle_lock_coordinate(
                    _lifecycle_coordinate(root, root), operation="update.layout"
                )
            )
            _require_held_receipt(owner, receipt)
        finally:
            if receipt is not None:
                os.close(receipt)
        plan, issued_plan = _plan_update_layout(
            root, decisions, steps=steps, content=content
        )
        if plan["update_plan_identity"] != expected:
            _fail("plan_stale", "update inputs changed after review; plan again")
        if not plan["applicable"]:
            _fail("plan_blocked", "the reviewed update plan is not applicable")
        bound = {row["owner"]: row for row in plan["steps"]}
        # C2: bind the REQUIRED delegation to the reviewed owner row of the
        # identity-checked re-plan (none when the plan binds no such row).
        from literate_ai.adapters.project_layout_source_intelligence_step import (
            bind_source_intelligence_delegation,
        )

        binding = bind_source_intelligence_delegation(issued_plan, expected)
        if binding is not None:
            # ADR 0082 §10: the REQUIRED source-intelligence owner runs only
            # in the protected owner recorded at process entry, before any of
            # its custody exists (typed refusal before the envelope).
            from literate_ai.adapters.project_layout_source_intelligence_step import (
                require_protected_update_owner,
            )

            require_protected_update_owner(expected)
            locks.enter_context(binding)
        # P2-local: ONE issued authorization for the re-planned, identity-
        # checked whole plan; handed only to the step whose bound effects
        # carry the P2-local placements (data, not a step name).
        local_authorization, local_owner = None, None
        if plan.get("local_edit_dispositions"):
            from literate_ai.adapters.project_layout_local_edit import (
                issue_local_edit_authorization,
            )

            # The issuer recomputes everything from the issued custody: it is
            # handed objects (the issued update plan, the framework StepPlan
            # carrying the P2-local placements, the binding step's StepPlan),
            # never IDs, owners or a disposition mapping.
            frameworks = [
                item
                for item in issued_plan.planned
                if any(
                    type(effect.get("row")) is dict
                    and effect["row"].get("owner") == "local-edit-framework-file"
                    for effect in item.effects
                )
            ]
            binders = {
                (row["owner"], row["plan_identity"])
                for row in plan["local_edit_dispositions"].values()
            }
            bindings = [
                item
                for item in issued_plan.planned
                if (item.owner, item.plan_identity) in binders
            ]
            if len(frameworks) != 1 or len(binders) != 1 or len(bindings) != 1:
                _fail(
                    "local_edit_binding_invalid",
                    "P2-local needs exactly one framework plan and one binding step",
                )
            framework_item, binding_item = frameworks[0], bindings[0]
            local_owner = framework_item.owner
            local_authorization = issue_local_edit_authorization(
                issued_plan, framework_item, binding_item
            )
        # S1b: ONE issued retirement capability for the framework step's
        # bound successor consumers, recomputed by the issuer from the issued
        # custody objects; closed when this operation's scope ends.
        retirement, retirement_owner = None, None
        consumer_plans = [
            item
            for item in issued_plan.planned
            if any(
                type(effect) is dict and effect.get("kind") == "successor-consumer"
                for effect in item.effects
            )
        ]
        if consumer_plans:
            from literate_ai.adapters.project_layout_successor_consumer import (
                consumer_retirement_operation,
                issue_consumer_retirement_authorization,
            )

            contents = [item for item in issued_plan.planned if item.owner == "content"]
            if len(consumer_plans) != 1 or len(contents) != 1:
                _fail(
                    "successor_consumer_unretired",
                    "successor consumers need one framework and one content plan",
                )
            operation = locks.enter_context(consumer_retirement_operation(root))
            retirement = issue_consumer_retirement_authorization(
                operation, issued_plan, consumer_plans[0], contents[0]
            )
            retirement_owner = consumer_plans[0].owner
        coordination = layout_coordination(root)
        protection = None
        if "historical_protects" in plan:
            # rev4 §4 (d): V apply start re-validates Q against U's anchors.
            protection = _historical_protection(root, plan["historical_protects"])
        # PARTIAL continuation: the metadata step's ALREADY-APPLIED completed
        # journal is admitted beside the new envelope only by its own plan
        # identity through the completed-placement decoder.
        already = [
            row["plan_identity"]
            for row in plan["steps"]
            if row["owner"] == "metadata"
            and [effect.get("kind") for effect in row.get("effects", ())]
            == ["already-applied"]
        ]
        # int8: every owner whose bound step is an ALREADY-APPLIED completed
        # journal (metadata, then a completed catalog/framework prefix), in
        # step order; preserved, never re-applied or compensated.
        preserved_owners = [
            row["owner"]
            for row in plan["steps"]
            if [effect.get("kind") for effect in row.get("effects", ())]
            == ["already-applied"]
        ]
        if preserved_owners and preserved_owners[0] != "metadata":
            _fail("plan_stale", "an already-applied prefix must start at metadata")
        container = _claim_container(
            coordination, completed=already[0] if already else None
        )
        if container is not None:
            created[coordination.container.relative_to(root).as_posix()] = container
        declared = tuple(sorted(decisions.get("declare_application", ())))
        # int7 (compensated PARTIAL resume): the successors' retained residue
        # of EARLIER compensated attempts already in the preserved ``litai/``
        # (canonical decoders), bound into this envelope so its own
        # compensation reports only what THIS attempt left; the earlier
        # evidence stays ordinary before-census state, never waived.
        prior_residue = (
            _preserved_predecessor_residue(
                root,
                tuple(selected),
                {row["owner"]: row["plan_identity"] for row in plan["steps"]},
                frozenset(preserved_owners),
            )
            if already
            else []
        )
        envelope = publish_envelope(
            coordination,
            {
                "project": str(root),
                "update_plan_identity": expected,
                # The operator's declared application decisions, bound by the
                # record identity, so committed recovery runs the SAME
                # canonical post-release audit.
                "declared_application": list(declared),
                # The ORIGINAL held L2-legacy lock parents' native nodes, taken
                # while held: only these retire after release (durable, so a
                # resumed finalization never claims a foreign replacement).
                "lock_directories": _lock_directory_witness(root),
                # Core-16: the root coordination THIS envelope created (its
                # L2-legacy coordinate and the project-scoped container),
                # with native node and security: compensation reports each
                # as retained only while it is still that node.
                "created_coordination": created,
                # The exact reviewed aggregate the public result reports; a
                # recovery restores it from here, never re-derives it.
                "pending_qualification": list(plan["pending_qualification"]),
                "steps": [
                    {"owner": row["owner"], "plan_identity": row["plan_identity"]}
                    for row in plan["steps"]
                ],
                # PARTIAL continuation: the owners whose step is an
                # ALREADY-APPLIED predecessor (preserved, never compensated by
                # this envelope); recovery restores the same decision from
                # here. Present only when non-empty (older records unchanged).
                **(
                    {"preserved_predecessors": preserved_owners}
                    if preserved_owners
                    else {}
                ),
                **({"preserved_residue": prior_residue} if prior_residue else {}),
                # §7.3 rev10 §3.6/§7: the protecting U records V bound, so the
                # committed finalization (apply or recovery) archives H under
                # exactly that protection. Present only when bound.
                **(
                    {"historical_protects": plan["historical_protects"]}
                    if "historical_protects" in plan
                    else {}
                ),
            },
        )
        results: list[dict] = []
        # L2-contained lives inside litai/. It is released before compensating
        # the step that created litai/ (whose recovery moves litai/ away and
        # re-acquires that coordinate itself); L1 still excludes every other
        # contained lifecycle operation meanwhile (§8.3).
        contained_lock = locks.enter_context(ExitStack())
        completed: list = []
        if protection is not None:
            # §7.3 A4 + rev4 §4 for the WHOLE step chain on a protecting root:
            # the owners' discovery scans exclude exactly U's Q, and the
            # child-set rule admits the names V's COMPLETED steps placed,
            # each decoded from that step's own witnessed journal records at
            # the moment of the check (never observed). Every other root:
            # no scope, exactly as before.
            from literate_ai.adapters.project_layout_historical_scope import (
                protecting,
                v_applying,
            )

            locks.enter_context(protecting(protection))
            locks.enter_context(
                v_applying(
                    lambda: _v_step_names(
                        root,
                        completed,
                        {row["owner"]: row["plan_identity"] for row in plan["steps"]},
                    )
                )
            )
        try:
            for step in selected:
                if step.successor and step.name in preserved_owners:
                    # int8 completed prefix: re-proved by the owner's decoder,
                    # never re-applied.
                    results.append(
                        _require_preserved_prefix(step.name, root, bound[step.name])
                    )
                    if after_step is not None:
                        after_step(step.name)
                    continue
                if step.successor:
                    # Native re-plan under L1 against the published
                    # predecessors; compared with the bound closure inside.
                    outcome = step.apply_bound(
                        root,
                        bound[step.name],
                        decisions,
                        plan,
                        **(
                            {"local_edits": local_authorization}
                            if step.name == local_owner
                            else {}
                        ),
                        **(
                            {"consumer_retirement": retirement}
                            if step.name == retirement_owner
                            else {}
                        ),
                    )
                    results.append({"owner": step.name, "status": "applied"})
                    completed.append(step)
                    del outcome
                    if after_step is not None:
                        after_step(step.name)
                    continue
                live = step.plan(root, decisions)
                if live.to_dict() != bound[step.name]:
                    raise _Refusal(
                        "project.layout.closure_changed",
                        f"the {step.name} owner's live closure differs from the "
                        "reviewed plan; refused before it wrote",
                    )
                outcome = step.apply(root, live, decisions)
                results.append({"owner": step.name, "status": "applied"})
                completed.append(step)
                if step.contained_after():
                    contained_lock.enter_context(  # L2-contained
                        hold_lifecycle_lock_coordinate(
                            _lifecycle_coordinate(root, root / "litai"),
                            operation="update.layout",
                        )
                    )
                del outcome
                if after_step is not None:
                    after_step(step.name)
            findings = audit(
                root,
                held=(
                    *_held_root_coordination(root),
                    *_active_root_coordination(root, coordination, envelope),
                ),
                **({"declared": declared} if declared else {}),
            )
            if findings:
                raise _Refusal(
                    "project.layout.containment_incomplete",
                    "framework members remain at the root: " + ", ".join(findings),
                )
        except (
            ProjectLayoutPlanError,
            ProjectError,
            _Refusal,
            OSError,
            ValueError,
        ) as exc:
            compensation = _compensate(
                root,
                selected,
                plan,
                coordination,
                envelope,
                release=contained_lock.close,
            )
            return _result(
                plan,
                envelope,
                results,
                status="compensated"
                if compensation["complete"]
                else "recovery_required",
                error={
                    "code": getattr(exc, "code", "project.layout.update_failed"),
                    "message": str(exc),
                },
                retained=compensation["retained"],
                retained_coordination=compensation["retained_coordination"],
                compensation=compensation["steps"],
                **(
                    {"retained_residue": compensation["retained_residue"]}
                    if "retained_residue" in compensation
                    else {}
                ),
            )
        mark_envelope(coordination, root, "committed")
        if after_step is not None:
            after_step("committed")
        return _finalize_committed(
            root,
            selected,
            plan,
            envelope,
            coordination,
            locks,
            results,
            after_step=after_step,
        )


def _v_step_names(root, steps, identities) -> dict:
    """rev4 §4 N(D) during V's apply (§7.3 protecting roots ONLY): the
    names each COMPLETED step of V placed in a child-checked Q directory,
    decoded at the moment of the check from that step's OWN witnessed
    journal records (``protected_names``: the metadata member placement
    record, a successor's journal intent). A step without a protected
    names decoder contributes nothing (any name it left refuses as a
    foreign child)."""
    names: dict = {}
    for step in steps:
        decoder = getattr(step, "protected_names", None)
        if decoder is None:
            continue
        for directory, found in decoder(root, identities[step.name]).items():
            names.setdefault(directory, set()).update(found)
    return {key: sorted(value) for key, value in sorted(names.items())}


def _finalize_committed(
    root, selected, plan, envelope, coordination, locks, results, *, after_step=None
) -> dict[str, Any]:
    """The ONE post-commit finalization, shared by apply and committed
    recovery (resumable at every boundary; NEVER compensates).

    Archive every owner journal, the envelope and the root coordinate under
    the held locks; release them; retire the composer's idle lock files and
    the emptied root ``.litai-locks`` directories by native node; then run
    the canonical ``containment_audit`` with the envelope-bound declared
    decisions and NO held exclusion. Residue is reported honestly
    (``post_commit_residue``), never compensated across the commit."""
    archived = _complete_archival(
        root, selected, plan, envelope, coordination, after_step=after_step
    )
    if after_step is not None:
        after_step("root-archived")
    lock_nodes = {
        name: tuple(node) for name, node in envelope.get("lock_directories", {}).items()
    }
    locks.close()
    if after_step is not None:
        after_step("locks-released")
    retired = _retire_composer_locks(root, plan)
    if lock_nodes and _exists(root / ".litai-locks"):
        retired.append(_retire_lock_directories(root, plan, lock_nodes))
    if after_step is not None:
        after_step("locks-retired")
    declared = tuple(envelope.get("declared_application", ()))
    protects = envelope.get("historical_protects")
    if protects is None:
        findings = containment_audit(root, declared=declared)
    else:
        # §7.3 A4: the post-commit audit sees a protecting U's exact Q as
        # retained (never residue); any changed Q row refuses first (I3).
        from literate_ai.adapters.project_layout_historical_scope import protecting

        with protecting(_historical_protection_rows(root, protects)):
            findings = containment_audit(root, declared=declared)
    result = _result(plan, envelope, results, status="applied", archived=archived)
    result["full_containment"] = not findings
    if findings:
        result["post_commit_residue"] = list(findings)
        # int21 (DESIGN 6.5): exit 0 ONLY when every step AND the canonical
        # containment audit succeed. The committed payload stays "applied"
        # (never compensated across the commit), but audit residue is a
        # NONZERO exit; the CLI returns this exit_status unchanged.
        result["exit_status"] = 1
    if retired:
        result["retired_locks"] = retired
    return result


def _lock_directory_witness(root: Path) -> dict:
    """Native nodes of the held root ``.litai-locks`` and its subdirectories."""
    from literate_ai.adapters.exclusive_directory import directory_node

    base = root / ".litai-locks"
    if not _exists(base):
        return {}
    result = {".": list(directory_node(base))}
    for name in sorted(os.listdir(base)):
        child = base / name
        if child.is_dir() and not child.is_symlink():
            result[name] = list(directory_node(child))
    return result


def _lock_membership(directory: Path, nodes: dict) -> bool:
    """Exactly the recorded nodes, every recorded child EMPTY."""
    from literate_ai.adapters.exclusive_directory import directory_node

    if tuple(directory_node(directory)) != nodes["."]:
        return False
    names = os.listdir(directory)
    for name in names:
        child = directory / name
        if (
            name == "."
            or name not in nodes
            or tuple(directory_node(child)) != nodes[name]
            or os.listdir(child)
        ):
            return False
    # int20 (M): EXACT membership: a recorded child that is missing is not
    # the recorded tree (never retired as if it were).
    return set(names) == set(nodes) - {"."}


def _retire_lock_directories(root: Path, plan: dict, nodes: dict) -> dict:
    """Retire the emptied root ``.litai-locks`` into history BY the ORIGINAL
    held node (S8 ``_retire_directory`` pattern): membership is exact at the
    rename boundary and again after the move; a foreign entry that appeared
    in between moves the directory BACK by its node, so foreign state stays
    at its original coordinate and the canonical audit still reports it."""
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        publish_directory_between_owned_parents_exclusive,
    )
    from literate_ai.adapters.project_layout_migration import _history_directory

    source = root / ".litai-locks"
    row = {"path": ".litai-locks"}
    try:
        if not _lock_membership(source, nodes):
            return {**row, "state": "live"}
        destination = _history_directory(root) / (
            "update-lock-directories-"
            + canonical_identity({"update_plan": plan["update_plan_identity"]}).digest
        )
        publish_directory_between_owned_parents_exclusive(
            source,
            destination,
            expected_source=nodes["."],
            expected_source_parent=directory_node(root),
            expected_destination_parent=directory_node(destination.parent),
        )
        if not _lock_membership(destination, nodes):
            publish_directory_between_owned_parents_exclusive(
                destination,
                source,
                expected_source=nodes["."],
                expected_source_parent=directory_node(destination.parent),
                expected_destination_parent=directory_node(root),
            )
            return {**row, "state": "live"}
    except (OSError, ValueError, ProjectLayoutPlanError):
        return {**row, "state": "refused"}
    return {
        **row,
        "state": "retired",
        "to": destination.relative_to(root).as_posix(),
    }


def _retire_composer_locks(root: Path, plan: dict) -> list[dict]:
    """Retire the composer's idle L1/L2-legacy lock FILES into history.

    Each file goes through ``_cache_lock.retire_idle_lock`` (win the owner's
    lock without waiting, inspect through that descriptor, exclusive
    no-replace move, re-prove the node). A lock some other process now holds
    stays in place and is reported ``live``; a substitute is ``foreign`` and
    preserved. The emptied ``.litai-locks`` directories retire separately,
    by node (``_retire_lock_directories``).
    """
    from literate_ai._cache_lock import IdleLockRetirementError, retire_idle_lock
    from literate_ai.adapters.project_layout_migration import _history_directory

    candidates = [
        root / ".literate-layout.write.lock",
        _lifecycle_coordinate(root, root),
    ]
    present = [path for path in candidates if os.path.lexists(path)]
    if not present:
        return []
    destination = _history_directory(root) / (
        "update-locks-"
        + canonical_identity({"update_plan": plan["update_plan_identity"]}).digest
    )
    try:
        os.mkdir(destination, 0o700)
    except FileExistsError:
        require_safe_directory(destination)
    rows = []
    for index, path in enumerate(present):
        try:
            state = retire_idle_lock(path, destination / f"{index}-{path.name}")
        except IdleLockRetirementError as exc:
            state = getattr(exc, "state", "refused")
        rows.append({"path": path.relative_to(root).as_posix(), "state": state})
    return rows


def _compensate(root, selected, plan, coordination, envelope, *, release=None) -> dict:
    """Reverse compensation through the owners' own recovery entry points.

    Core-16 (compensation census, design §6.5/§7.3): on ``compensated`` the
    result lists every coordination endpoint this envelope CREATED and left
    in place, each by its creating witness (``retained_coordination``), and
    its path in ``retained``; nothing pre-existing or foreign is listed."""
    from literate_ai.adapters.project_layout_update_envelope import (
        mark_envelope,
        retire_compensated_envelope,
    )

    rows, retained = [], []
    complete = True
    identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
    ordered = tuple(selected)
    for index in reversed(range(len(ordered))):
        step = ordered[index]
        identity = identities[step.name]
        successors = tuple(
            (later.name, identities[later.name]) for later in ordered[index + 1 :]
        )
        bound_effects = next(
            (
                row.get("effects", [])
                for row in plan["steps"]
                if row["owner"] == step.name
            ),
            [],
        )
        if [row.get("kind") for row in bound_effects] == ["already-applied"]:
            # PARTIAL continuation: the owner's ALREADY-APPLIED predecessor
            # placement predates this envelope; it is preserved, never rolled
            # back by this envelope's compensation.
            rows.append({"owner": step.name, "status": "preserved_predecessor"})
            continue
        try:
            if not step.applied(root, identity):
                rows.append({"owner": step.name, "status": "refused_before_write"})
                continue
            if step.contained_after() and release is not None:
                release()
            step.compensate_after(root, identity, successors)
            rows.append({"owner": step.name, "status": "compensated"})
        except (ProjectLayoutPlanError, ProjectError, OSError, ValueError) as exc:
            complete = False
            rows.append(
                {
                    "owner": step.name,
                    "status": "recovery_required",
                    "error": getattr(exc, "code", type(exc).__name__),
                }
            )
            break
    if complete:
        mark_envelope(coordination, root, "compensated")
        # Retire the compensated envelope from the canonical coordinate into
        # retained history, so a fresh plan can publish a new one (it is
        # evidence and is never deleted).
        retire_compensated_envelope(coordination, root)
    retained.extend(_retained_artifacts(coordination))
    residue = (
        _preserved_predecessor_residue(
            root,
            ordered,
            identities,
            frozenset(envelope.get("preserved_predecessors", ("metadata",))),
        )
        if complete and any(row["status"] == "preserved_predecessor" for row in rows)
        else []
    )
    # int7: residue an EARLIER compensated attempt left (bound in this
    # envelope at creation) is pre-existing state, never this envelope's.
    prior = set(envelope.get("preserved_residue", ()))
    residue = [name for name in residue if name not in prior]
    # Created coordination is reported ONLY in ``retained_coordination``:
    # exact, non-recursive rows (``retained`` lists journals and envelopes,
    # whose subtrees the owner decoders vouch for); never a directory prefix.
    coordinates = (
        _retained_coordination(root, coordination, envelope, plan, retained)
        if complete
        else []
    )
    return {
        "complete": complete,
        "steps": rows,
        "retained": retained,
        "retained_coordination": coordinates,
        **({"retained_residue": residue} if residue else {}),
    }


def _require_preserved_prefix(owner: str, root: Path, bound: dict) -> dict:
    """int8: an already-applied catalog/framework prefix step at apply."""
    from literate_ai.adapters.project_layout_continuation import (
        completed_catalog_prefix,
    )
    from literate_ai.adapters.project_layout_framework_step import (
        require_already_applied,
    )
    from literate_ai.adapters.project_layout_framework_transaction import (
        completed_framework_prefix,
    )

    decoders = {
        "catalog": completed_catalog_prefix,
        "framework": completed_framework_prefix,
    }
    if owner not in decoders:
        _fail("plan_stale", f"the {owner} owner issues no completed prefix")
    return require_already_applied(owner, root, bound, decoders[owner])


def _preserved_predecessor_residue(
    root, ordered, identities, preserved=frozenset({"metadata"})
) -> list[str]:
    """PARTIAL compensation (design §4.2): the metadata owner's completed
    placement is PRESERVED, so the compensated successors' own retained
    journals stay inside ``litai/`` as their evidence (the fresh flow's
    metadata rollback carries them away instead). They are reported EXACTLY,
    path by path, as admitted by the SAME canonical successor residue
    decoders the metadata rollback uses (``_successor_residue``: bound
    identity, rolled-back marker, recorded nodes and security, closing
    membership; ``admit_output_config_residue``). Never a prefix."""
    from literate_ai.adapters.project_layout_migration import _successor_residue
    from literate_ai.adapters.project_layout_output_owner import (
        admit_output_config_residue,
    )

    base = Path(root) / "litai"
    journals = tuple(
        (step.name, identities[step.name])
        for step in ordered
        if step.name != "metadata" and step.name not in preserved
    )
    names = _successor_residue(Path(root), base, journals) | set(
        admit_output_config_residue(Path(root), base)
    )
    return sorted("litai/" + name for name in names)


def _create_lifecycle_coordinate(root: Path):
    """Create the absent parts of the root L2-legacy coordinate WITH creating
    witnesses; return ``(rows, descriptor)``.

    Directories go through ``publish_witnessed_directory`` (core-15 witnessed
    stage under the held parent, exclusive publish). The lock file is opened
    ``O_CREAT|O_EXCL|O_NOFOLLOW`` relative to its held parent: success proves
    THIS open created the inode, and its node and security are read from that
    creating descriptor (kept open so the caller binds the owner's held
    descriptor to it). Pre-existing parts are never claimed."""
    from literate_ai.adapters.project_layout_migration import (
        publish_witnessed_directory,
    )
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    lock = _lifecycle_coordinate(root, root)
    rows: dict = {}
    for directory in (lock.parent.parent, lock.parent):
        if not os.path.lexists(directory):
            rows[directory.relative_to(root).as_posix()] = publish_witnessed_directory(
                directory
            )
    if os.path.lexists(lock):
        return rows, None
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        if os.name == "nt":  # pragma: no cover - native Windows only
            descriptor = os.open(lock, flags, 0o600)
        else:
            parent = os.open(lock.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                held = os.fstat(parent)
                witnessed = rows.get(lock.parent.relative_to(root).as_posix())
                if (
                    witnessed is not None
                    and [held.st_dev, held.st_ino] != witnessed["node"][:2]
                ):
                    _fail("recovery_conflict", "the lock directory was replaced")
                descriptor = os.open(lock.name, flags, 0o600, dir_fd=parent)
            finally:
                os.close(parent)
    except FileExistsError:
        return rows, None  # another creator won: never claimed
    try:
        opened = os.fstat(descriptor)
        if os.name == "nt":  # pragma: no cover - native Windows only
            import msvcrt

            security = native_security_identity_of_handle(
                msvcrt.get_osfhandle(descriptor)
            )
        else:
            security = native_security_identity_of_handle(descriptor)
    except BaseException:
        os.close(descriptor)
        raise
    rows[lock.relative_to(root).as_posix()] = {
        "kind": "file",
        "node": [opened.st_dev, opened.st_ino, stat.S_IMODE(opened.st_mode)],
        "security": security,
    }
    return rows, descriptor


def _require_held_receipt(owner, receipt) -> None:
    """The lifecycle owner's HELD descriptor is the node our creating
    descriptor created (never a node substituted between the two opens)."""
    if receipt is None:
        return
    from literate_ai.adapters.lifecycle_lock import held_lifecycle_descriptor

    created, held = os.fstat(receipt), os.fstat(held_lifecycle_descriptor(owner))
    if (created.st_dev, created.st_ino) != (held.st_dev, held.st_ino):
        _fail(
            "recovery_conflict",
            "the held lifecycle lock is not the node this update created",
        )


def _children_reported(path: Path, reported: set, root: Path) -> list[str] | None:
    """Sorted member names when EVERY member of ``path`` is itself a reported
    row; ``None`` otherwise (a foreign member keeps the directory unreported,
    so it stays visible to an exact census)."""
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    # A4 (§7.3): a protecting U's exact Q rows are not foreign members.
    names = sorted(
        name for name in os.listdir(path) if not retained_excluded(path / name)
    )
    prefix = path.relative_to(root).as_posix() + "/"
    if all(prefix + name in reported for name in names):
        return names
    return None


def _retained_coordination(
    root, coordination, envelope, plan, retained=()
) -> list[dict]:
    """Created coordination endpoints left in place after compensation.

    The composer's own (envelope ``created_coordination``, creating-witness
    rows) and the metadata owner's root lock coordinates (its rolled-back
    journal's lock custody). Each row is EXACT and non-recursive: listed only
    while the live path IS the witnessed node with the witnessed security; a
    directory row also names its ``members`` and is listed only when every
    member is itself a reported row or (for the coordination container) a
    retained journal/envelope its owner decoders admit. A replaced, changed,
    pre-existing or foreign-populated coordinate is never listed."""
    from literate_ai.adapters.project_layout_migration import (
        _require_owned_container,
        compensated_lock_coordinates,
    )
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        _RECORD,
        COMPENSATED_PREFIX,
        require_retired_compensated,
    )

    # The witness is the retired compensated envelope record that carries
    # ``created_coordination`` (validated by the ONE envelope decoder).
    record = None
    if _exists(coordination.container):
        for name in sorted(os.listdir(coordination.container)):
            if not name.startswith(COMPENSATED_PREFIX):
                continue
            try:
                value = require_retired_compensated(coordination, root, name)
            except (ProjectLayoutPlanError, OSError):
                continue
            if value["identity"] == envelope["identity"]:
                record = str(coordination.container / name / _RECORD)
    if record is None:
        return []
    candidates = []
    for relative, row in envelope.get("created_coordination", {}).items():
        path = root / relative
        if not os.path.lexists(path):
            continue
        node = path.lstat()
        kind = "directory" if stat.S_ISDIR(node.st_mode) else "file"
        if (
            stat.S_ISLNK(node.st_mode)
            or kind != row["kind"]
            or [node.st_dev, node.st_ino, stat.S_IMODE(node.st_mode)] != row["node"]
            or native_security_identity(path) != row["security"]
        ):
            continue
        candidates.append(
            {
                "path": relative,
                "kind": kind,
                "node": list(row["node"]),
                "security": row["security"],
                "owner": "composer",
                "witness": record,
            }
        )
    identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
    if "metadata" in identities:
        listed = {row["path"] for row in candidates}
        candidates.extend(
            row
            for row in compensated_lock_coordinates(root, identities["metadata"])
            if row["path"] not in listed
        )
    container = (
        coordination.container.relative_to(root).as_posix()
        if coordination.container.is_relative_to(root)
        else None
    )
    journals = {
        Path(entry).relative_to(root).as_posix()
        for entry in retained
        if Path(entry).is_relative_to(root)
    }
    # Files first, then directories deepest first: a directory is listed only
    # when all its members are already listed (finite, exact membership).
    reported: dict = {}
    for row in sorted(
        candidates,
        key=lambda item: (item["kind"] == "directory", -item["path"].count("/")),
    ):
        if row["kind"] == "file":
            reported[row["path"]] = row
            continue
        path = root / row["path"]
        if row["path"] == container:
            try:
                _require_owned_container(coordination)
            except (ProjectLayoutPlanError, OSError):
                continue
            members = sorted(os.listdir(path))
            if not all(f"{container}/{name}" in journals for name in members):
                continue
        else:
            members = _children_reported(path, set(reported), root)
            if members is None:
                continue
        reported[row["path"]] = {**row, "members": members, "recursive": False}
    return sorted(reported.values(), key=lambda row: row["path"])


def _retained_artifacts(coordination) -> list[str]:
    """This owner's retained journals and envelopes only (never a Git admin
    directory's unrelated entries)."""
    from literate_ai.adapters.project_layout_update_envelope import (
        COMPENSATED_PREFIX,
        envelope_path,
    )

    if not _exists(coordination.container):
        return []
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    owned = {coordination.journal.name, envelope_path(coordination).name}
    return [
        str(coordination.container / name)
        for name in sorted(os.listdir(coordination.container))
        # A4 (§7.3): a protecting U's retained singleton is never residue.
        if not retained_excluded(coordination.container / name)
        and name in owned
        or name.startswith(
            (
                "rolled-back-",
                coordination.journal.name + "-rolled-back-",
                COMPENSATED_PREFIX,
                "update-stage-",
            )
        )
    ]


def _complete_archival(
    root, selected, plan, envelope, coordination, *, after_step=None
) -> dict:
    """Post-commit only: archive every owner journal, then the envelope, then
    the root coordinate. Every call is idempotent at its live or history
    coordinate, so recovery may resume after a crash between any two."""
    from literate_ai.adapters.project_layout_migration import archive_root_coordination
    from literate_ai.adapters.project_layout_update_envelope import archive_envelope

    identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
    archived = {}
    protects = envelope.get("historical_protects")
    if protects is not None:
        # §7.3 H3: V's OWN history directory, witnessed in S, before any
        # owner archival uses it (idempotent across a crash).
        from literate_ai.adapters.project_layout_historical_retention import (
            prepare_v_history,
        )

        v_history = prepare_v_history(
            _historical_protection_rows(root, protects), plan["update_plan_identity"]
        )
        # Later V (§7.3): V's own names in protected directories, from V's
        # witnessed records only, so a LATER V admits them to its child-set
        # rule through this record (never by observation).
        from literate_ai.adapters.project_layout_historical_retention import (
            record_v_members,
            recorded_v_members,
        )

        protection_rows = _historical_protection_rows(root, protects)
        members = recorded_v_members(protection_rows, plan["update_plan_identity"])
        if members is None:
            members = _exact_v_members(root, selected, coordination, identities)
            record_v_members(protection_rows, plan["update_plan_identity"], members)
        if after_step is not None:
            after_step("historical-history")
    for step in selected:
        archived[step.name] = step.archive(root, identities[step.name])
    if protects is not None:
        archived["historical"] = _archive_historical(root, coordination, v_history)
        if after_step is not None:
            after_step("historical-archived")
    archived["envelope"] = str(
        archive_envelope(coordination, root, envelope["identity"])
    )
    if after_step is not None:
        after_step("envelope-archived")
    if "metadata" in identities:
        archived["root_coordination"] = archive_root_coordination(
            root, identities["metadata"], envelope["identity"]
        )
    return archived


def _exact_v_members(root, selected, coordination, identities) -> dict:
    """Item 5 (§7.3): EXACTLY V's names that remain in protected directories
    after the committed archival. Admission comes ONLY from V's witnessed
    records (the metadata member placement record, each successor's own
    ``protected_names`` decoder); the set is then only NARROWED: a name the
    records declare but that is not live (declared, never created) and a
    name the step's own archival moves out of the protected directory
    (``archived_names``: e.g. the output/config journal into history) are
    not recorded. Observation never adds a name."""
    members = {"litai/.literate": {"history"}}
    if "metadata" in identities:
        # A5: the metadata owner's placed units, decoded from ITS OWN
        # member placement record (live or archived journal).
        from literate_ai.adapters.project_layout_migration import (
            protected_member_names,
        )

        for directory, names in protected_member_names(
            root, coordination, identities["metadata"]
        ).items():
            members.setdefault(directory, set()).update(names)
    # Item 5: every SUCCESSOR's names in protected directories, decoded
    # from that step's OWN journal records (``protected_names``), before
    # any owner archival moves a journal.
    for step in selected:
        if step.name == "metadata":
            continue
        decoder = getattr(step, "protected_names", None)
        if decoder is None:
            continue
        for directory, names in decoder(root, identities[step.name]).items():
            members.setdefault(directory, set()).update(names)
    for step in selected:
        moved = getattr(step, "archived_names", None)
        if moved is None:
            continue
        for directory, names in moved(root, identities[step.name]).items():
            members.get(directory, set()).difference_update(names)
    exact = {}
    for directory, names in sorted(members.items()):
        live = sorted(
            name for name in names if os.path.lexists(root / directory / name)
        )
        if live:
            exact[directory] = live
    return exact


def _historical_protection_rows(root: Path, protects: list):
    """Post-commit: the bound protection with every Q ROW unchanged (I3).
    V's own members exist by now, so the child-set admission of V's names is
    V's closing-membership concern, not the archival's."""
    from literate_ai.adapters.project_layout_historical_retention import (
        load_retention,
        rows_unchanged,
    )
    from literate_ai.adapters.project_layout_migration import layout_coordination

    retention = load_retention(Path(root), layout_coordination(Path(root)))
    if retention is None or retention.binding() != protects:
        _fail("anchor_invalid", "the protecting anchors are not the ones V bound")
    rows_unchanged(retention)
    return retention


def _archive_historical(root: Path, coordination, v_history: list) -> dict:
    """§7.2-§7.5 inside V's committed boundary, after the owners' journals
    are archived and before the envelope: H and the metadata-recovery
    journal move to their declared history coordinates, and the retained
    historical metadata journal is proved to be in the Git administration
    directory ONLY, exactly its anchored Q (§7.5 as clarified by
    DESIGN-AMENDMENT-7.5). That is a clean state (no ``unresolved``). Any
    refusal (archive, Q, location or target conflict) propagates typed and
    leaves the committed envelope for ``--recover`` (nonzero)."""
    from literate_ai.adapters.project_layout_historical_recovery import (
        archive_historical,
    )

    result = archive_historical(
        root, coordination, v_committed=True, v_history_node=v_history
    )
    if (
        type(result) is not dict
        or result.get("retained", {}).get("location") != "git-admin"
    ):
        _fail("recovery_conflict", "historical archival ended without its §7.5 proof")
    return {"archived": result["archived"], "retained": result["retained"]}


def recover_update_layout(
    start: Path,
    expected: str,
    *,
    steps: Sequence[OwnerStep] | None = None,
) -> dict[str, Any]:
    """Resume a retained envelope: archival after commit, else compensation."""
    from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate
    from literate_ai.adapters.project_layout_migration import layout_coordination
    from literate_ai.adapters.project_layout_update_envelope import (
        find_archived_committed,
        load_envelope,
        retire_compensated_envelope,
    )

    selected = tuple(default_steps() if steps is None else steps)
    root = detect_layout_state(start).root
    with ExitStack() as locks:
        from literate_ai._lock_order import enforced

        locks.enter_context(enforced())  # S7: same global order in recovery
        locks.enter_context(ProjectConfigurationStore.layout_lock(root))
        coordination = layout_coordination(root)
        envelope = load_envelope(coordination, root)
        historical = (
            _historical_state(root, coordination)
            if envelope is None and _exists(coordination.journal)
            else None
        )
        if historical is not None and historical["active"] is not None:
            # §7.3: resume the ANCHORED historical U (never re-derived from a
            # tree its own progress has changed).
            return _recover_orphan(
                root,
                selected,
                historical["active"]["planned"]["orphan"],
                expected,
                coordination,
                locks,
            )
        if historical is not None and historical["protecting"]:
            if any(
                row["planned"]["orphan"]["update_plan_identity"] == expected
                for row in historical["protecting"]
            ):
                _fail("recovery_unavailable", "the historical recovery is complete")
        if (
            envelope is None
            and _exists(coordination.journal)
            and not (historical is not None and historical["protecting"])
        ):
            # int15 (§7.3): owner journals without an envelope. Re-derived
            # under the layout lock; ``None`` (row-16 PARTIAL) falls through.
            orphan = orphan_recovery_plan(
                root,
                coordination,
                completed=_exists(coordination.journal / "completed"),
            )
            if orphan is not None:
                return _recover_orphan(
                    root, selected, orphan, expected, coordination, locks
                )
        if envelope is None:
            # A crash after the committed envelope's own archival: locate and
            # validate it from the user-facing update plan identity alone.
            # Finalization resumes at EVERY post-commit stage (root archive,
            # lock release/retirement, audit) from the one canonically
            # validated committed envelope for this update plan.
            found = list(find_archived_committed(root, update_plan_identity=expected))
            if len(found) != 1:
                _fail("recovery_unavailable", "no update envelope is retained")
            envelope = found[0]
        if envelope["update_plan_identity"] != expected:
            _fail("plan_stale", "the retained envelope binds another update plan")
        preserved = set(envelope.get("preserved_predecessors", ()))
        plan = {
            "steps": [
                {
                    "owner": row["owner"],
                    "plan_identity": row["plan_identity"],
                    # The envelope's own record of an ALREADY-APPLIED
                    # predecessor step (PARTIAL), never re-derived.
                    "effects": [{"kind": "already-applied"}]
                    if row["owner"] in preserved
                    else [],
                }
                for row in envelope["steps"]
            ],
            "update_plan_identity": expected,
        }
        recorded = {}
        if "pending_qualification" in envelope:
            plan["pending_qualification"] = list(envelope["pending_qualification"])
        else:
            # A legacy @1 envelope recorded no aggregate: say so, typed, and
            # never report an empty (silently qualified) list.
            plan["pending_qualification"] = None
            recorded["pending_qualification_unrecorded"] = {
                "code": "project.layout.pending_qualification_unrecorded",
                "reason": (
                    "the retained update envelope predates the recorded "
                    "pending aggregate; plan the update again to list them"
                ),
            }
        by_name = {step.name: step for step in selected}
        ordered = [by_name[row["owner"]] for row in envelope["steps"]]
        if envelope["state"] == "committed":
            contained = root / "litai"
            locks.enter_context(
                hold_lifecycle_lock_coordinate(
                    _lifecycle_coordinate(
                        root, contained if _exists(contained) else root
                    ),
                    operation="update.recover",
                )
            )
            return {
                **_finalize_committed(
                    root, ordered, plan, envelope, coordination, locks, []
                ),
                **recorded,
            }
        if envelope["state"] == "compensated":
            # Crash between the compensated marker and retirement.
            retire_compensated_envelope(coordination, root)
            coordinates = _retained_coordination(
                root, coordination, envelope, plan, _retained_artifacts(coordination)
            )
            return _result(
                plan,
                envelope,
                [],
                status="compensated",
                retained=_retained_artifacts(coordination),
                retained_coordination=coordinates,
                **recorded,
            )
        locks.enter_context(
            hold_lifecycle_lock_coordinate(
                _lifecycle_coordinate(root, root), operation="update.recover"
            )
        )
        compensation = _compensate(root, ordered, plan, coordination, envelope)
        return _result(
            plan,
            envelope,
            [],
            status="compensated" if compensation["complete"] else "recovery_required",
            retained=compensation["retained"],
            retained_coordination=compensation["retained_coordination"],
            compensation=compensation["steps"],
            **(
                {"retained_residue": compensation["retained_residue"]}
                if "retained_residue" in compensation
                else {}
            ),
            **recorded,
        )


def _recover_orphan(root, selected, orphan, expected, coordination, locks) -> dict:
    """§7.3 envelope-less recovery: exactly the plan's §7.1 owner rows in
    order (framework, catalog, metadata), each called ONCE through the same
    owner entry point the envelope compensation uses, with the ORIGINAL later
    chain members as its successors. An owner an interrupted earlier run
    already recovered (its journal canonically decoded with the owner-issued
    ``rolled-back`` marker, in the re-derived plan) is reported
    ``already_recovered`` and never recovered twice. Finalization and renewal
    are never called."""
    from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate

    if orphan["update_plan_identity"] != expected:
        _fail("plan_stale", "the retained owner journals bind another recovery plan")
    locks.enter_context(
        hold_lifecycle_lock_coordinate(
            _lifecycle_coordinate(root, root), operation="update.recover"
        )
    )
    if "compatibility" in orphan:
        # §7.3 historical U (rev10): the scoped A1 owner recoveries, M1-a,
        # the fresh selection and the transfers into H, under the private
        # host anchors. Typed refusals propagate; success only when every
        # step verified and ``recovery-complete.json`` was written.
        from literate_ai.adapters.project_layout_historical_recovery import (
            recover_historical,
        )

        outcome = recover_historical(root, orphan, coordination)
        return {
            "schema": RESULT_SCHEMA,
            "status": "recovered",
            "update_plan_identity": expected,
            "envelope_identity": None,
            "recovery_plan": {
                key: value for key, value in orphan.items() if key != "historical"
            },
            "steps": [],
            "compensation": outcome.get("steps", []),
            "historical": {
                key: value for key, value in outcome.items() if key != "steps"
            },
            "full_containment": False,
            "pending_qualification": None,
            "pending_qualification_unrecorded": {
                "code": "project.layout.pending_qualification_unrecorded",
                "reason": (
                    "the historical recovery records no pending aggregate; "
                    "plan the update again to list them"
                ),
            },
            "qualification": False,
            "writes": True,
            "exit_status": 0,
            "retained": _retained_artifacts(coordination),
        }
    by_name = {step.name: step for step in selected}
    chain = [tuple(row) for row in orphan["chain"]]
    rows, complete = [], True
    for row in orphan["recoveries"]:
        owner, identity = row["owner"], row["plan_identity"]
        successors = tuple(chain[chain.index((owner, identity)) + 1 :])
        if orphan["observed"].get(owner, {}).get("rolled_back"):
            rows.append({"owner": owner, "status": "already_recovered"})
            continue
        try:
            if owner not in by_name:
                _fail("recovery_unavailable", f"the {owner} owner is not registered")
            by_name[owner].compensate_after(root, identity, successors)
            rows.append({"owner": owner, "status": "compensated"})
        except (ProjectLayoutPlanError, ProjectError, OSError, ValueError) as exc:
            complete = False
            rows.append(
                {
                    "owner": owner,
                    "status": "recovery_required",
                    "error": getattr(exc, "code", type(exc).__name__),
                }
            )
            break
    return {
        "schema": RESULT_SCHEMA,
        "status": "compensated" if complete else "recovery_required",
        "update_plan_identity": expected,
        "envelope_identity": None,
        "recovery_plan": orphan,
        "steps": [],
        "compensation": rows,
        "full_containment": False,
        "pending_qualification": None,
        "pending_qualification_unrecorded": {
            "code": "project.layout.pending_qualification_unrecorded",
            "reason": (
                "owner journals without an update envelope record no pending "
                "aggregate; plan the update again to list them"
            ),
        },
        "qualification": False,
        "writes": True,
        "exit_status": 1,
        "retained": _retained_artifacts(coordination),
    }


def _result(plan, envelope, steps, *, status, **extra) -> dict[str, Any]:
    succeeded = status == "applied"
    return {
        "schema": RESULT_SCHEMA,
        "status": status,
        "update_plan_identity": plan["update_plan_identity"],
        "envelope_identity": envelope["identity"],
        "steps": steps,
        "full_containment": succeeded,
        "pending_qualification": plan["pending_qualification"],
        "qualification": False,
        "writes": True,
        "exit_status": 0 if succeeded else 1,
        **extra,
    }


def content_decisions(
    *,
    take_upstream=(),
    keep_local=(),
    resolutions: Path | None = None,
    adopt_added: bool = False,
    unpin: bool = False,
    follow_ref: str | None = None,
    allow_major: bool = False,
    record_work_items: bool = False,
    queue: str | None = None,
) -> dict[str, Any]:
    """Canonical content-update choices bound into ``update_plan_identity``.

    A resolutions file is bound by its exact bytes identity (never its path),
    so a different file or edited reviews make the plan stale.
    """
    value: dict[str, Any] = {
        "take_upstream": sorted(set(take_upstream)),
        "keep_local": sorted(set(keep_local)),
        "adopt_added": bool(adopt_added),
        "unpin": bool(unpin),
        "follow_ref": follow_ref,
        "allow_major": bool(allow_major),
        "record_work_items": bool(record_work_items),
        "queue": queue if record_work_items else None,
        "resolutions": None,
    }
    if resolutions is not None:
        data = Path(resolutions).read_bytes()
        value["resolutions"] = "sha256:" + hashlib.sha256(data).hexdigest()
    return value

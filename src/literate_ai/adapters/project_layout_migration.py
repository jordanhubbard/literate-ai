"""Acknowledged placement of legacy retained-project manifest and producer records."""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat
import subprocess
import sys
import tempfile
import types
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from literate_ai._cache_lock import exclusive_cache_lock
from literate_ai._filesystem import require_safe_directory, stat_identity_value
from literate_ai.adapters.catalog_import import _contained_catalog_records
from literate_ai.adapters.conversion_authority import FilesystemConversionAuthorityStore
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    move_file_between_owned_parents_exclusive,
    publish_directory_between_owned_parents_exclusive,
)
from literate_ai.adapters.forward_skill_placement import plan_forward_skill_placement
from literate_ai.adapters.project_layout_filesystem import (
    charge_access,
    flush_migration_directory,
    read_migration_file,
    write_migration_file,
    write_witnessed_file,
)
from literate_ai.adapters.project_layout_held_controls import seal_dependencies
from literate_ai.adapters.project_layout_native_identity import (
    bind_native_identity_boundaries as _bind_native_identity_boundaries,
)
from literate_ai.adapters.project_layout_native_identity import (
    bind_native_identity_calls as _bind_native_identity_calls,
)
from literate_ai.adapters.project_layout_observation import observed as _owner
from literate_ai.adapters.project_layout_observation import observed_call as _owner_call
from literate_ai.adapters.project_layout_operation_custody import (
    hold_migration_namespaces,
)
from literate_ai.adapters.project_layout_planning import (
    _CONVERSION_RECORDS,
    _MAX_FILE_BYTES,
    _PRODUCERS,
    _SHARED,
    ProjectLayoutPlanError,
    _capture,
    _fail,
    _git_state,
    _stamp,
    census_excluded,
    census_identity,
    plan_project_layout,
)
from literate_ai.adapters.repository_lineage import FilesystemRepositoryLineageStore
from literate_ai.adapters.retained_harness_receipts import (
    _load_retained_documents,
    _require_qualified_parity,
)
from literate_ai.adapters.update_merge import UpdateBases
from literate_ai.contracts import (
    CatalogImportsFile,
    ProjectInitializationBaseline,
    ProjectInitializationOrigin,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.paths import canonical_relative_posix_path
from literate_ai.documentation import _INLINE_LINK, extract_markdown_links
from literate_ai.projects import (
    CATALOG_PLACEMENT_ROOTS,
    CATALOG_SOURCE_ROOTS,
    CONTAINED_SKILL_ROOT,
    PROJECT_FILENAME,
    ProjectConfigurationStore,
    documentation_reference_files,
    load_project,
    serialize_project_configuration,
)
from literate_ai.test_receipts import (
    _canonical_tracked_bytes,
    _parse_tracked,
    _policy_mismatch,
)

globals().update(_bind_native_identity_calls(globals(), ("stat_identity_value",)))
# The planner's held Windows lock reader is reached through ``_capture``.
_held_current = seal_dependencies(
    lambda message: _fail("recovery_conflict", message),
    (sys.modules[__name__], "_capture"),
    (sys.modules[_capture.__module__], "_capture"),
    (sys.modules[_capture.__module__], "held_read"),
    binding=(sys.modules[__name__], "_held_current"),
)
del _bind_native_identity_calls

SCHEMA = "literate-ai/project-layout-migration@1"
JOURNAL_SCHEMA = "literate-ai/project-layout-migration-journal@1"
_JOURNAL = "literate-layout-migration"
_RECORDS = tuple(".literate/" + name for name in sorted(_PRODUCERS))
_SOURCES = (*_RECORDS, PROJECT_FILENAME)
_IMPORTS = ".literate/imports.json"
_REQUIRED_SOURCES = frozenset(_SOURCES) - {_IMPORTS}
_CONVERSION_SOURCES = frozenset(".literate/" + name for name in _CONVERSION_RECORDS)
# A generated project carries no conversion producer records (G2).
_GENERATED_REQUIRED_SOURCES = _REQUIRED_SOURCES - _CONVERSION_SOURCES


def _required_sources(paths) -> frozenset[str]:
    """Select the producer closure the recorded profile requires.

    Conversion authority is the converted-profile discriminator. Its presence
    keeps every converted record (and parity) mandatory; its absence admits
    only the generated closure, and any stray conversion record is refused.
    """
    if ".literate/conversion-authority.json" in paths:
        return _REQUIRED_SOURCES
    if _CONVERSION_SOURCES & set(paths):
        _fail(
            "migration_profile",
            "conversion producer records exist without conversion authority",
        )
    return _GENERATED_REQUIRED_SOURCES


_LEGACY_RECEIPT = "verification/current.json"
_LEGACY_RELEASE_POLICY = "literate.release.json"
_PRODUCER_LOCKS = (
    ".literate/conversion-authority.lock",
    ".literate/repository-lineage.lock",
)


def _ordered_sources(files: dict) -> tuple[str, ...]:
    additional = sorted(set(files) - set(_SOURCES))
    return (
        *(path for path in _RECORDS if path in files),
        *additional,
        PROJECT_FILENAME,
    )


_GIT_ENVIRONMENT = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    }
)
# The ONE canonical project-scoped root coordinate (design §4.3; constraint 2).
# It is used only when the project root has no direct Git administration (a
# Git subdirectory or a project without Git). It is an exclusive, owner-private
# container for this owner's staging, journal and rolled-back archives, and the
# envelope record beside them; on envelope success its journals are archived
# under litai/.literate/history/ and the emptied container is retired by this
# owner by native identity.
ROOT_COORDINATION = "." + _JOURNAL
_ROOT_JOURNAL = "journal"


@dataclass(frozen=True, slots=True)
class LayoutCoordination:
    """Where the metadata owner keeps its journal for one project root."""

    root: Path
    container: Path
    journal: Path
    scope: str  # "git-toplevel" | "git-subdirectory" | "no-git"

    @property
    def project_scoped(self) -> bool:
        return self.scope != "git-toplevel"

    def rolled_back(self, inode: int) -> Path:
        name = "rolled-back-" if self.project_scoped else f"{_JOURNAL}-rolled-back-"
        return self.container / f"{name}{inode}"


def _inside_git(root: Path) -> bool:
    observed = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    return observed.returncode == 0 and observed.stdout.strip() == "true"


@_owner("migration.layout_coordination")
def layout_coordination(root: Path) -> LayoutCoordination:
    """Resolve the journal coordinate with the layout lease's own rule.

    ``(layout_metadata_directory(root) or root)`` (projects.py) selects the Git
    administration of a worktree toplevel, else the project root, whose
    coordinate is the reserved ``.literate-layout-migration`` container. This
    never creates anything.
    """
    root = Path(root)
    # Inside a ``charging_reads`` ledger (a decoder re-resolving the
    # coordinate), the root, its Git marker probe and the container probe
    # are charged before they happen.
    for probe in (root, root / ".git", root / ROOT_COORDINATION):
        charge_access(probe)
    require_safe_directory(root)
    # S4: the POSIX-only gate is removed; Windows writers run under
    # ``hold_migration_namespaces`` custody bound by ``bind_coordination_custody``.
    if os.environ.keys() & _GIT_ENVIRONMENT:
        _fail("git_unavailable", "migration requires actual Git worktree authority")
    directory = ProjectConfigurationStore.layout_metadata_directory(root)
    if directory is not None:
        if directory.stat().st_dev != root.stat().st_dev:
            _fail(
                "git_unavailable", "migration requires same-volume Git administration"
            )
        observed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        if observed.returncode or Path(observed.stdout.strip()) != root:
            _fail("git_unavailable", "migration requires the application worktree root")
        return LayoutCoordination(root, directory, directory / _JOURNAL, "git-toplevel")
    container = root / ROOT_COORDINATION
    require_safe_directory(container, allow_missing=True)
    scope = "git-subdirectory" if _inside_git(root) else "no-git"
    return LayoutCoordination(root, container, container / _ROOT_JOURNAL, scope)


def publish_witnessed_directory(path: Path) -> dict:
    """Create ONE directory at ``path`` (under a SHARED parent such as the
    project root) with a creating witness, and return its witness row
    ``{kind, node: [dev, ino, permission bits], security}``.

    Core-16 (Codex: "absent then captured" is not creation proof): the node
    is created as a private top stage by core-15's ``create_witnessed_stage``
    (held, bound parent; name-filtered kernel creation events; identity and
    security read from the CREATING descriptor), then published to ``path``
    with the exclusive no-replace mover bound to that witnessed node. An
    occupied ``path`` refuses typed and the stage is preserved; the published
    node must still be that empty node with that security."""
    from literate_ai.adapters.project_layout_filesystem import create_witnessed_stage
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    path = Path(path)
    stage = create_witnessed_stage(path.parent, ".stage-")
    # Bind the publication to the ORIGINAL creating-parent witness (node and
    # security the creator held), never to a later recapture of the path.
    parent = tuple(stage.parent_node)
    if native_security_identity(path.parent) != stage.parent_security:
        _fail(
            "recovery_conflict",
            f"the parent of {path.name} changed after the witnessed creation; "
            "the stage is preserved",
        )
    try:
        publish_directory_between_owned_parents_exclusive(
            stage.path,
            path,
            expected_source=tuple(stage.node),
            expected_source_parent=parent,
            expected_destination_parent=parent,
        )
    except (FileExistsError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict",
            f"{path.name} appeared or changed while this owner created it; the "
            "witnessed stage is preserved",
        ) from exc
    _flush(path.parent)
    published = directory_node(path)
    if (
        tuple(directory_node(path.parent)) != parent
        or native_security_identity(path.parent) != stage.parent_security
        or published[:2] != tuple(stage.node[:2])
        or os.listdir(path)
        or native_security_identity(path) != stage.security
    ):
        _fail("recovery_conflict", f"{path.name} changed after its creation")
    return {
        "kind": "directory",
        "node": [published[0], published[1], stat.S_IMODE(published[2])],
        "security": stage.security,
    }


def _claim_container(
    coordination: LayoutCoordination,
    expected: str | None = None,
    *,
    completed: str | None = None,
) -> dict | None:
    """Create the project-scoped container exclusively, or admit an owned one.

    An existing container is admitted only when it is a safe, private
    directory of this user whose every entry is a rolled-back journal of this
    owner for this project, validated by its record and native identity
    (``_require_rolled_back``). Anything else, including a pending journal or
    envelope, refuses: a name prefix never establishes ownership.
    """
    if not coordination.project_scoped:
        return None
    container = coordination.container
    if os.path.lexists(container):
        _require_owned_container(coordination, expected, completed=completed)
        return None
    # Core-16: created with a creating witness (never "absent, then
    # captured"); the row is that witness, returned to the caller.
    witness = publish_witnessed_directory(container)
    # A fresh container is admitted by the same platform-native decision: on
    # Windows mkdir's mode sets no DACL, so the inherited descriptor decides.
    _require_private_coordination(container)
    return witness


def _nt_current_user_sid() -> str:  # pragma: no cover - native Windows only
    """String SID of this process token's user (TokenUser), via advapi32."""
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        0x0008,
        ctypes.byref(token),  # TOKEN_QUERY
    ):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(  # TokenUser = 1
            token, 1, buffer, size, ctypes.byref(size)
        ):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation failed")
        sid = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise OSError(ctypes.get_last_error(), "ConvertSidToStringSidW failed")
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)


def nt_private_violations(owner: str | None, aces, *, user_sid: str) -> list[str]:
    """Layout-local NT PRIVACY decision for the owner-private coordination.

    Stricter than the shared release-runner writer custody (which is left
    unchanged): the record may hold future and original copies of repo-local
    operator configuration, so ANY allow ACE (read, list, traverse or write;
    any non-zero mask) for a principal other than SYSTEM, Administrators or
    this process's user is a violation, as is an owner outside that set or a
    NULL DACL. Pure, so the policy is testable on any host.
    """
    from literate_ai.adapters.release_runner_channel import (
        _NT_ALLOW_TYPES,
        NT_TRUSTED_WRITERS,
    )

    trusted = NT_TRUSTED_WRITERS | {user_sid}
    violations = set()
    if owner not in trusted:
        violations.add(f"owner {owner}")
    if aces is None:
        violations.add("<NULL DACL>")
        return sorted(violations)
    violations |= {
        sid
        for ace_type, mask, sid in aces
        if ace_type in _NT_ALLOW_TYPES and mask and sid not in trusted
    }
    return sorted(violations)


def _require_private_coordination(
    container: Path, *, security=None, user_sid: str | None = None
) -> None:
    """Platform-native privacy admission of the project-scoped container.

    POSIX: mode 0700-private (no group/other bits) and owned by this UID.
    Windows: ``nt_private_violations`` over the node's owner and DACL as read
    by the existing NT reader (``release_runner_channel._nt_security``): no
    untrusted principal may read, list, traverse or write; owner and NULL DACL
    refuse. ``st_mode`` is never a DACL privacy proof, and the full descriptor
    identity (``native_security_identity``) is preservation evidence, not
    privacy authorization. ``security``/``user_sid`` substitute the native
    readers in modelled tests.
    """
    if os.name == "nt" or security is not None:
        from literate_ai._filesystem import stat_is_link_or_reparse

        node = container.lstat()
        if stat_is_link_or_reparse(node) or not stat.S_ISDIR(node.st_mode):
            _fail("recovery_pending", "the project-scoped layout coordinate is unsafe")
        try:
            if security is None:
                from literate_ai.adapters.release_runner_channel import _nt_security

                security = _nt_security
            owner, aces = security(os.fspath(container))
            user = user_sid if user_sid is not None else _nt_current_user_sid()
        except OSError as exc:
            raise ProjectLayoutPlanError(
                "recovery_pending",
                "the project-scoped layout coordinate's descriptor is unreadable",
            ) from exc
        violations = nt_private_violations(owner, aces, user_sid=user)
        if violations:
            _fail(
                "recovery_pending",
                "the project-scoped layout coordinate is not private to this user: "
                + ", ".join(violations),
            )
        return
    observed = container.lstat()
    if stat.S_IMODE(observed.st_mode) & 0o077 or observed.st_uid != os.getuid():
        _fail("recovery_pending", "the project-scoped layout coordinate is foreign")


def _require_owned_container(
    coordination: LayoutCoordination,
    expected: str | None = None,
    *,
    completed: str | None = None,
) -> list[str]:
    """``completed`` (PARTIAL continuation only; the composer passes the
    metadata step's ALREADY-APPLIED plan identity): the live journal is then
    admitted only as the ORIGINAL owner's COMPLETED placement with exactly
    that plan identity (``completed_metadata_placement``: canonical decoder,
    completion marker, every recorded node and record)."""
    container = coordination.container
    require_safe_directory(container)
    _require_private_coordination(container)
    names = sorted(os.listdir(container))
    for name in names:
        if completed is not None and name == coordination.journal.name:
            custody = completed_metadata_placement(coordination.root)
            if custody is None or custody["plan_identity"] != completed:
                _fail(
                    "recovery_pending",
                    "the live metadata journal is not the completed placement",
                )
            continue
        if name == "update" and expected is not None:
            # The composer's pending envelope beside this journal, naming this
            # exact metadata plan (design Q3), is admitted; nothing else is.
            from literate_ai.adapters.project_layout_update_envelope import (
                load_envelope,
            )

            envelope = load_envelope(coordination, coordination.root)
            if (
                envelope is not None
                and envelope["state"] == "pending"
                and any(
                    step["owner"] == "metadata" and step["plan_identity"] == expected
                    for step in envelope["steps"]
                )
            ):
                continue
        if name.startswith("compensated-update-"):
            # A retired, fully compensated envelope: retained history of this
            # owner, validated by the envelope decoder and its native inode.
            from literate_ai.adapters.project_layout_update_envelope import (
                require_retired_compensated,
            )

            require_retired_compensated(coordination, coordination.root, name)
            continue
        _require_rolled_back(coordination, name)
    return [name for name in names if name != "update"]


def _require_rolled_back(coordination: LayoutCoordination, name: str) -> dict:
    """Validate one retained rolled-back journal with the owner's own decoder.

    The full ``_load_journal`` validation applies (schema, canonical identity,
    plan identity, member files and their recorded native/plan bindings),
    plus the rolled-back marker, project binding and the native inode that
    names the archive.
    """
    path = coordination.container / name
    try:
        if not name.startswith("rolled-back-"):
            raise ValueError("not a rolled-back journal")
        charge_access(path)
        require_safe_directory(path)
        if str(path.lstat().st_ino) != name.removeprefix("rolled-back-"):
            raise ValueError("rolled-back journal was replaced")
        recorded = json.loads(_file(path / "intent.json")[1])
        expected = recorded["plan"]["plan_identity"]
        _, intent = _load_journal(coordination, expected, path)
        if (
            intent["plan"]["project"] != str(coordination.root)
            or _file(path / "rolled-back")[1] != b"rolled back\n"
        ):
            raise ValueError("rolled-back journal does not bind this project")
    except (KeyError, TypeError, ValueError, OSError, RecursionError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_pending",
            f"the project-scoped layout coordinate holds foreign or pending "
            f"state: {name}",
        ) from exc
    return intent


_MAX_RECOVERY_HISTORY_ENTRIES = 4096


def retained_recovery_history(
    root: Path, charge=None, *, limit: int = _MAX_RECOVERY_HISTORY_ENTRIES
) -> dict[str, str | None]:
    """This root's OWN retained recovery HISTORY: the EXACT files a
    compensated update left beside the metadata owner's journal, each
    admitted only as a record its owner issued. It records moved coordinates
    as history and is never a live consumer of them.

    Returns ``{root-relative POSIX file path: identity}``; the identity is
    the recorded sha256 the owner bound (``None`` where the owner's own
    decoder proved the record's node and bytes itself). There is NO prefix or
    container admission: every returned path is one recorded member.

    - ``compensated-update-<inode>`` (``require_retired_compensated``: the
      envelope decoder admits no unknown entry, the compensated state and the
      native inode that names it): its record and terminal marker.
    - ``rolled-back-<inode>`` (``_require_rolled_back``: journal decoder,
      plan identity, project binding, marker, the inode that names it; and
      its preserved ``future`` at the recorded ``future_node``): its
      ``intent.json`` and ``rolled-back`` marker; each placed after-image
      ``future/<path>`` at its recorded ``placed_node`` with its recorded
      ``to`` bytes and mode; each edited reference ``edited/<path>`` at its
      recorded ``edited_node`` with its ``to`` bytes and mode; and the exact
      names the SUCCESSOR owners' registered residue decoders
      (``_successor_residue``, ``admit_output_config_residue``: recorded
      rows, nodes, bytes, security and closing membership) admit in
      ``future`` for the successor steps of the ONE retained compensated
      envelope that bound this metadata journal.

    Anything else (an extra or foreign child, a replaced node, a changed
    byte, an entry no decoder accepts, an unpaired journal) is not returned,
    so it stays an ordinary member of every consumer census. Read-only.

    ``charge(relative)`` is the caller's ORIGINAL read ledger: it is called
    BEFORE each read this function performs, and a refusal it raises (the
    ledger's bound) propagates; it is never swallowed as a decoder
    rejection.

    Custody: the container is walked ONCE before any decoder runs
    (``_walk_recovery_history``: POSIX held no-follow descriptors, or on
    Windows the held NT namespace of ``project_layout_historical_native``):
    every node is charged before any access to it, a link or reparse point is
    recorded and never descended, and a directory swapped for a link refuses
    typed. At most ``limit`` nodes are walked (each charged node counts; no
    read-ahead). The decoders then run inside ``charging_reads``: every
    original read owner they use charges AT ACCESS (``charge_access``: file
    reads, stat-family probes including ABSENT names, listings, and each
    listed child before it is touched), so a node that appears after the
    walk is charged before any stat, open or listing of it. The same walk
    runs again after the decoders; any difference (a node added, removed or
    replaced meanwhile) refuses typed, so such a node never yields an
    admission either."""
    from literate_ai.adapters.project_layout_filesystem import charging_reads
    from literate_ai.adapters.project_layout_output_owner import (
        admit_output_config_residue,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        _RECORD,
        COMPENSATED_PREFIX,
        require_retired_compensated,
    )

    root = Path(root)
    ledger = charge if charge is not None else (lambda _relative: None)
    # A ledger refusal is remembered and re-raised after every decoder call:
    # decoders wrap ValueError (ProjectLayoutPlanError is one) into their own
    # typed rejection, which must never turn a BUDGET refusal into ordinary
    # unproven history.
    refused: list[BaseException] = []

    def charge(relative: str) -> None:
        if refused:
            raise refused[0]
        try:
            ledger(relative)
        except Exception as exc:
            refused.append(exc)
            raise

    def propagate() -> None:
        if refused:
            raise refused[0]

    def on_read(path: Path) -> None:
        # Every migration file read inside a decoder (``_file`` /
        # ``read_migration_file``) is charged before its first access.
        path = Path(os.path.abspath(path))
        charge(
            path.relative_to(root).as_posix()
            if path.is_relative_to(root)
            else str(path)
        )

    drift = _history_drift

    def walk(base: str) -> dict:
        """One held, no-follow, charged walk of the container: ``{relative:
        native facts}`` for every node below it (POSIX descriptors or the
        held NT namespace)."""
        counted = [0]

        def step(path: str) -> None:
            # Counted and charged BEFORE the node is stat'ed or opened.
            counted[0] += 1
            if counted[0] > limit:
                exc = ProjectLayoutPlanError(
                    "reference_consumers_unresolved",
                    f"retained recovery history exceeds its node bound of {limit}",
                )
                refused.append(exc)
                raise exc
            charge(path)

        return _walk_recovery_history(root, base, step=step, charge=charge)

    try:
        coordination = layout_coordination(root)
    except (
        ProjectLayoutPlanError,
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
    ):
        # No resolvable coordinate: nothing is admitted (every file stays an
        # ordinary census member).
        return {}
    container = coordination.container
    if (
        not coordination.project_scoped
        or container.parent != root
        or not container.is_relative_to(root)
    ):
        return {}
    base = container.relative_to(root).as_posix()
    walked = walk(base)
    if not walked:
        return {}
    names = sorted(
        path.removeprefix(base + "/")
        for path in walked
        if path.count("/") == base.count("/") + 1
    )
    envelopes: dict[str, dict] = {}
    journals: dict[str, dict] = {}
    rejected = (ProjectLayoutPlanError, OSError, KeyError, TypeError, ValueError)
    admitted: dict[str, str | None] = {}
    with charging_reads(on_read):
        for name in names:
            if not name.startswith((COMPENSATED_PREFIX, "rolled-back-")):
                continue
            try:
                if name.startswith(COMPENSATED_PREFIX):
                    envelopes[name] = require_retired_compensated(
                        coordination, root, name
                    )
                    continue
                intent = _require_rolled_back(coordination, name)
                future = container / name / "future"
                if list(directory_node(future)) != intent["future_node"]:
                    continue
                journals[name] = intent
            except rejected:
                propagate()
                continue
            propagate()
        for name in sorted(envelopes):
            admitted[f"{base}/{name}/{_RECORD}"] = None
            admitted[f"{base}/{name}/compensated"] = None
        for name, intent in sorted(journals.items()):
            admitted.update(
                _recovery_journal_rows(
                    root,
                    container / name,
                    f"{base}/{name}",
                    intent,
                    envelopes,
                    charge=charge,
                    propagate=propagate,
                    residue=lambda future, successors: (
                        set(_successor_residue(root, future, successors))
                        | set(admit_output_config_residue(root, future))
                    ),
                )
            )
    propagate()
    if walk(base) != walked:
        raise drift("retained recovery history changed while it was decoded")
    # Only walked regular files are ever admitted.
    return {
        path: identity
        for path, identity in admitted.items()
        if path in walked and stat.S_ISREG(walked[path][2])
    }


def _history_drift(message: str) -> ProjectLayoutPlanError:
    return ProjectLayoutPlanError("framework_source_changed", message)


def _walk_recovery_history(root: Path, base: str, *, step, charge) -> dict:
    """The custody walk of ``retained_recovery_history``. ``charge(".")`` and
    ``charge(base)`` precede holding the root and the container;
    ``step(relative)`` counts and charges each node below it before it is
    stat'ed or opened. A missing container is ``{}``. POSIX holds no-follow
    directory descriptors; Windows has no portable ``openat``/``fstatat``/
    ``scandir(fd)`` (the reason ``require_safe_directory`` branches), so it
    walks the held NT namespace instead (never a POSIX-only primitive)."""
    from literate_ai.adapters import project_layout_historical_native as native

    if native.windows():
        return _walk_recovery_history_nt(root, base, step=step, charge=charge)
    return _walk_recovery_history_posix(root, base, step=step, charge=charge)


def _walk_recovery_history_posix(root: Path, base: str, *, step, charge) -> dict:
    """Held no-follow descriptors: ``openat(O_NOFOLLOW)``, ``scandir`` on the
    held fd and ``fstatat`` without following."""
    from literate_ai._filesystem import _open_readonly_directory_component

    facts: dict = {}

    def descend(descriptor: int, relative: str) -> None:
        with os.scandir(descriptor) as stream:
            for child in stream:
                path = f"{relative}/{child.name}"
                step(path)
                info = os.stat(child.name, dir_fd=descriptor, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode):
                    facts[path] = (
                        info.st_dev,
                        info.st_ino,
                        info.st_mode,
                        info.st_size,
                        info.st_mtime_ns,
                    )
                    continue
                try:
                    held, opened = _open_readonly_directory_component(
                        descriptor, child.name
                    )
                except (OSError, RuntimeError) as exc:
                    raise _history_drift(
                        f"retained recovery history node changed: {path}"
                    ) from exc
                try:
                    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                        raise _history_drift(
                            f"retained recovery history node replaced: {path}"
                        )
                    facts[path] = (opened.st_dev, opened.st_ino, opened.st_mode)
                    descend(held, path)
                finally:
                    os.close(held)

    charge(".")
    try:
        top, _ = _open_readonly_directory_component(None, str(root))
    except (OSError, RuntimeError) as exc:
        raise _history_drift("the project root could not be held") from exc
    try:
        charge(base)
        try:
            held, opened = _open_readonly_directory_component(top, base)
        except FileNotFoundError:
            return {}
        except (OSError, RuntimeError) as exc:
            raise _history_drift("the layout coordinate could not be held") from exc
        try:
            facts[base] = (opened.st_dev, opened.st_ino, opened.st_mode)
            descend(held, base)
        finally:
            os.close(held)
    finally:
        os.close(top)
    return facts


def _walk_recovery_history_nt(root: Path, base: str, *, step, charge) -> dict:
    """The held NT namespace (``project_layout_historical_native``): every
    directory is opened AS ITSELF (``FILE_FLAG_OPEN_REPARSE_POINT``, a
    reparse point refuses) and held WITHOUT delete sharing, so no held
    component can be renamed, deleted or replaced by a junction while its
    children are read; children are STREAMED from the held directory
    (``FindFirstFileW``/``FindNextFileW``, no read-ahead, the held identity
    re-bound around the enumeration) and each child is ``lstat``'ed by its
    name below the held directory; a child directory's handle identity must
    be the node its ``lstat`` named. Native failures refuse typed."""
    from contextlib import closing

    from literate_ai._filesystem import stat_is_link_or_reparse
    from literate_ai.adapters import project_layout_historical_native as native

    code = "framework_source_changed"
    facts: dict = {}

    def descend(held, relative: str) -> None:
        with closing(native.children(held, code=code)) as stream:
            for name in stream:
                path = f"{relative}/{name}"
                step(path)
                info = native.entry(held, name)
                if info is None:
                    raise _history_drift(
                        f"retained recovery history node changed: {path}"
                    )
                if stat_is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
                    facts[path] = (
                        info.st_dev,
                        info.st_ino,
                        info.st_mode,
                        info.st_size,
                        info.st_mtime_ns,
                    )
                    continue
                try:
                    child = native.open_node(
                        held.path / name, directory=True, code=code
                    )
                except OSError as exc:
                    raise _history_drift(
                        f"retained recovery history node changed: {path}"
                    ) from exc
                try:
                    if child.identity != native.stat_identity(info):
                        raise _history_drift(
                            f"retained recovery history node replaced: {path}"
                        )
                    facts[path] = (info.st_dev, info.st_ino, info.st_mode)
                    descend(child, path)
                finally:
                    native.close(child)

    charge(".")
    try:
        top = native.open_node(root, directory=True, code=code)
    except OSError as exc:
        raise _history_drift("the project root could not be held") from exc
    try:
        charge(base)
        try:
            held = native.open_node(top.path / base, directory=True, code=code)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise _history_drift("the layout coordinate could not be held") from exc
        try:
            opened = native.stat_of(held, code=code)
            facts[base] = (opened.st_dev, opened.st_ino, opened.st_mode)
            descend(held, base)
        finally:
            native.close(held)
    finally:
        native.close(top)
    return facts


def _recovery_journal_rows(
    root, entry, relative, intent, envelopes, *, charge, propagate, residue
) -> dict:
    """One decoded rolled-back journal's exact recorded members (see
    ``retained_recovery_history``)."""
    identity = intent["plan"]["plan_identity"]
    bound = [
        value
        for value in envelopes.values()
        if any(
            step["owner"] == "metadata" and step["plan_identity"] == identity
            for step in value["steps"]
        )
    ]
    rows: dict[str, str | None] = {
        f"{relative}/intent.json": None,
        f"{relative}/rolled-back": None,
    }
    records = [
        (f"future/{path}", row["placed_node"], row["to"], row["mode"])
        for path, row in intent["files"].items()
    ] + [
        (f"edited/{path}", row["edited_node"], row["to"], row["mode"])
        for path, row in intent.get("edits", {}).items()
    ]
    for member, node, digest, mode in records:
        location = entry / member
        charge(f"{relative}/{member}")
        if not os.path.lexists(location):
            continue
        try:
            live_node, content, live_mode = _file(location)
        except (ProjectLayoutPlanError, OSError):
            propagate()
            continue
        propagate()
        if (live_node, _identity(content), live_mode) == (node, digest, mode):
            rows[f"{relative}/{member}"] = digest
    if len(bound) == 1:
        preserved = bound[0].get("preserved_predecessors") or []
        successors = tuple(
            (step["owner"], step["plan_identity"])
            for step in bound[0]["steps"]
            if step["owner"] != "metadata" and step["owner"] not in preserved
        )
        future = entry / "future"
        try:
            names = residue(future, successors)
        except (ProjectLayoutPlanError, OSError, KeyError, TypeError, ValueError):
            propagate()
            names = set()  # unproven successor residue: none admitted
        propagate()
        for member in sorted(names):
            path = future / member
            charge(f"{relative}/future/{member}")
            if os.path.isfile(path) and not os.path.islink(path):
                rows.setdefault(f"{relative}/future/{member}", None)
    return rows


def _worktree(root: Path) -> Path:
    """Compatibility: the coordination container (Git admin or root coordinate).

    NOT necessarily Git administration: for a Git subdirectory or a project
    without Git it is the project-scoped root dot-container. Namespace custody
    must use ``bind_coordination_custody``, never treat this as a Git admin.
    """
    return layout_coordination(root).container


def bind_coordination_custody(namespace, coordination: LayoutCoordination) -> None:
    """Bind S4 Windows namespace custody by the REAL coordination scope.

    - Git worktree toplevel: the genuine Git administration directory is
      bound as the Git admin (``hold_git_admin``).
    - Git subdirectory / no Git: the coordinate is the project-scoped root
      dot-container INSIDE the already-held project root. It is never passed
      off as Git administration; mutation parents stay confined to the held
      root (``hold_project_scoped``). The container may not exist yet.

    POSIX yields no namespace owner (None): existing descriptor-relative
    exclusive publication and lifecycle/layout locks keep their behaviour.
    """
    if namespace is None:
        return
    if coordination.project_scoped:
        namespace.hold_project_scoped(coordination.container)
    else:
        namespace.hold_git_admin(coordination.container)


@_owner("migration.require_worktree_members")
def _require_worktree_members(root: Path, coordinates: tuple[str, ...]) -> None:
    gitlinks = set()
    if ProjectConfigurationStore.layout_metadata_directory(root) is not None or (
        _inside_git(root)
    ):
        # In a subdirectory ls-files lists only the project's own prefix,
        # relative to the project root, so sibling links are out of scope.
        staged = subprocess.run(
            ["git", "-C", str(root), "ls-files", "--stage", "-z"],
            capture_output=True,
            check=False,
            timeout=10,
        )
        if staged.returncode:
            _fail("git_unavailable", "cannot inspect index boundaries")
        for item in staged.stdout.split(b"\0"):
            if item.startswith(b"160000 "):
                gitlinks.add(os.fsdecode(item.split(b"\t", 1)[1]))
    for coordinate in coordinates:
        target = root / coordinate
        for parent in target.parents:
            if parent == root:
                break
            relative = parent.relative_to(root).as_posix()
            if relative in gitlinks or os.path.lexists(parent / ".git"):
                _fail(
                    "git_boundary",
                    f"migration path belongs to another worktree: {coordinate}",
                )
        if coordinate in gitlinks:
            _fail("git_boundary", f"migration path is a Git link: {coordinate}")


def _identity(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


@_owner("migration.file")
def _file(path: Path) -> tuple[list[int], bytes, int]:
    return read_migration_file(
        path, maximum_bytes=_MAX_FILE_BYTES, fail=_fail, stamp=_stamp
    )


def _flush(directory: Path) -> None:
    flush_migration_directory(directory)


def _write(path: Path, content: bytes, mode: int = 0o600) -> None:
    write_migration_file(path, content, mode)


def _write_witnessed(path: Path, build, mode: int = 0o600):
    """A fresh owned leaf binding its creating descriptor's native witness."""
    return write_witnessed_file(path, build, mode)


def _reference_framework_base_transition(root, files, rewritten, edits, documents):
    """Build a current base only for original owned before-bytes, never review pins.

    The caller stages this ordinary producer record with the reference edits in
    the existing journal. Historical initialization rows and old blobs remain.
    """
    if not documents:
        return None

    def original_record(path):
        raw = _file(root / path)[1]
        if _identity(raw) != files[path]["identity"]:
            _fail("plan_stale", f"reference producer changed during planning: {path}")
        return raw

    baseline = ProjectInitializationBaseline.from_dict(
        json.loads(original_record(".literate/initialization-baseline.json"))
    )
    origin = ProjectInitializationOrigin.from_dict(
        json.loads(original_record(".literate/initialization-origin.json"))
    )
    if baseline.origin_identity != origin.identity:
        _fail(
            "reference_authority", "reference initialization origin and baseline differ"
        )
    checkpoint = ".literate/update-bases.json"
    old = original_record(checkpoint)
    bases = _owner_call(
        "update_merge.bases_from_observed",
        UpdateBases.from_observed,
        root,
        rewritten.get(checkpoint, old),
        observe_once=True,
    )
    initial = {row.path: row.identity.uri for row in baseline.files}
    imported = set()
    if _IMPORTS in files:
        catalog = CatalogImportsFile.from_dict(json.loads(original_record(_IMPORTS)))
        imported.update(
            row.path
            for item in (*catalog.imports, *catalog.decisions)
            for row in item.files
        )
    changed = False
    for path, content in documents.items():
        before = bases.scopes["framework"].get(path, initial.get(path))
        if (
            path not in imported
            and path not in bases.scopes["catalog"]
            and path not in bases.sources
            and before == edits[path]["from"]
        ):
            bases.advance("framework", path, content)
            changed = True
    return bases.serialized() if changed else None


def _documentation_edits(
    project,
    requested: tuple[str, ...],
    files: dict,
    moved: dict,
    *,
    catalog_paths: bool = False,
) -> tuple[dict, dict, list]:
    root = project.root
    plans, contents, mandatory = {}, {}, []
    approved = set(requested)
    for path in approved:
        canonical_relative_posix_path(path, label="reviewed reference")
    if len(approved) != len(requested):
        _fail("reference_authority", "duplicate reference approval")
    for document in sorted(
        {
            project.agent_skill,
            *_owner_call(
                "projects.documentation_reference_files",
                documentation_reference_files,
                project,
            ),
        }
    ):
        if document.suffix.casefold() != ".md":
            continue
        path = document.relative_to(root).as_posix()
        _, old, mode = _file(document)
        text = old.decode("utf-8")
        lines = text.splitlines(keepends=True)
        reviewed = []
        for link in extract_markdown_links(text):
            target = urlsplit(link.destination)
            if target.scheme or target.netloc or not target.path:
                continue
            subject = posixpath.normpath(
                posixpath.join(posixpath.dirname(path), unquote(target.path))
            )
            if subject not in moved:
                continue
            if (
                path not in approved
                or path in _SHARED
                or files.get(path, {}).get("role") == "application"
                or link.syntax != "inline"
            ):
                mandatory.append({"path": path, "line": link.line, "target": subject})
                continue
            target_path = posixpath.relpath(
                "litai/" + subject, posixpath.dirname(path) or "."
            )
            replacement = urlunsplit(
                ("", "", target_path, target.query, target.fragment)
            )
            line = lines[link.line - 1]
            candidates = [
                match.span(3 if match.group(3) is not None else 4)
                for match in _INLINE_LINK.finditer(line)
                if (match.group(3) or match.group(4)) == link.destination
            ]
            if len(candidates) != 1:
                mandatory.append({"path": path, "line": link.line, "target": subject})
                continue
            start, end = candidates[0]
            lines[link.line - 1] = line[:start] + replacement + line[end:]
            reviewed.append(
                {"line": link.line, "from": link.destination, "to": replacement}
            )
        if catalog_paths:
            for line_number, line in enumerate(lines, 1):
                edits = []
                tokens = list(re.finditer(r"(?<!\x60)\x60([^\x60]+)\x60(?!\x60)", line))
                command = re.match(
                    r"^\s*litai (?:lock|plan|rebuild|generate) "
                    r"((?:components|samples)/[A-Za-z0-9_./-]+)(?:\s|$)",
                    line,
                )
                if command and f"{command[1].removesuffix('/')}/component.md" in moved:
                    tokens.append(command)
                for match in tokens:
                    token = match[1]
                    subject = token.removesuffix("/")
                    if subject.split("/", 1)[0] not in CATALOG_SOURCE_ROOTS:
                        continue
                    selected = subject in moved or match is command
                    if match is not command and token.endswith("/"):
                        subtree = {
                            name for name in files if name.startswith(subject + "/")
                        }
                        selected = bool(subtree) and subtree.issubset(moved)
                    if not selected:
                        continue
                    if (
                        path not in approved
                        or path in _SHARED
                        or files.get(path, {}).get("role") == "application"
                    ):
                        mandatory.append(
                            {"path": path, "line": line_number, "target": subject}
                        )
                        continue
                    replacement = f"litai/{token}"
                    edits.append((*match.span(1), replacement))
                    reviewed.append(
                        {"line": line_number, "from": token, "to": replacement}
                    )
                boundary = len(line)
                for start, end, replacement in sorted(edits, reverse=True):
                    if end > boundary:
                        _fail(
                            "reference_authority",
                            f"overlapping references in {path} at line {line_number}",
                        )
                    line = line[:start] + replacement + line[end:]
                    boundary = start
                lines[line_number - 1] = line
        if reviewed:
            new = "".join(lines).encode("utf-8")
            plans[path] = {
                "from": _identity(old),
                "to": _identity(new),
                "mode": mode,
                "links": reviewed,
            }
            contents[path] = new
    if approved - set(plans) - {item["path"] for item in mandatory}:
        _fail(
            "reference_authority",
            "approval selects no discovered moved-target reference",
        )
    return plans, contents, mandatory


# RESERVED-NAMESPACE PLACEHOLDER RULE (metadata owner, proof P1-placeholder;
# the explicit ownership decision is DESIGN §3.1 row 11a, for review). It is
# a CURRENT SEMANTIC rule, not a provenance or history claim:
#   1. the coordinate is ``<name>/.gitkeep`` for a name in the initializer's
#      finite placeholder inventory (v1.3.1 ``_GITKEEP_CANDIDATES``, equal to
#      the current ``INITIALIZER_PLACEHOLDER_ROOTS``);
#   2. ``<name>`` is CURRENTLY declared by the manifest as that framework root
#      (component/sample root, ``mcp_roots``, or ``verification`` via the
#      legacy ``test_receipt``); never an old or custom coordinate;
#   3. exact empty bytes, a regular single-link file (no-follow ``lstat``),
#      outside the protected application partition, with no
#      initialization/import/base record (those belong to other proofs);
#   4. ``<name>`` is not an independent child (no ``.git`` / manifest in it).
# BOUNDARY (stated, not hidden): bytes cannot distinguish histories. An
# operator-created empty ``.gitkeep`` meeting 1-4 is reclassified as the
# framework root's placeholder and moves, with identical empty bytes, to the
# same declared root's contained coordinate. Nothing else in the root is
# covered by this rule (other members stay held as typed blockers).
_V131_PLACEHOLDER_ROOTS = ("components", "samples", "mcps", "verification")
_EMPTY_IDENTITY = "sha256:" + hashlib.sha256(b"").hexdigest()


def _declared_placeholder_root(definition, name: str) -> bool:
    if name in {"components", "samples"}:
        return name in definition.component_roots or (
            name in definition.repository_policy.sample_component_roots
        )
    if name == "mcps":
        return name in definition.mcp_roots
    return definition.test_receipt == _LEGACY_RECEIPT


def _charge(root: Path, relative: str) -> None:
    """Charge the active operation ledger BEFORE one stat-family probe
    (G3-A: every stat'ed coordinate is charged before the I/O)."""
    from literate_ai.adapters.project_layout_planning import _CAPTURE_CHARGE

    charge = _CAPTURE_CHARGE.get()
    if charge is not None:
        charge(root, relative)


# Fixed named read owners, one per probe kind: the primitive is resolved
# INSIDE the owner (never an owner argument), so the observation key is
# (name, root, relative) only. The probe, its position in the selector's
# short-circuit order and its error are unchanged.
@_owner("migration.charged_lstat")
def _charged_lstat(root: Path, relative: str):
    _charge(root, relative)
    return os.lstat(root / relative)


@_owner("migration.charged_lexists")
def _charged_lexists(root: Path, relative: str):
    _charge(root, relative)
    return os.path.lexists(root / relative)


def _initializer_placeholders(root: Path, definition, files: dict) -> set[str]:
    from literate_ai.adapters.project_initialization import (
        INITIALIZER_PLACEHOLDER_ROOTS,
    )

    if INITIALIZER_PLACEHOLDER_ROOTS != _V131_PLACEHOLDER_ROOTS:
        _fail("migration_profile", "initializer placeholder inventory changed")
    selected = set()
    for name in _V131_PLACEHOLDER_ROOTS:
        path = name + "/.gitkeep"
        row = files.get(path)
        provenance = (row or {}).get("provenance") or {}
        if (
            row is None
            or not _declared_placeholder_root(definition, name)
            or row.get("role") == "application"
            or row.get("identity") != _EMPTY_IDENTITY
            or row.get("size") != 0
            or provenance.get("imports")
            or provenance.get("catalog_base") is not None
            or provenance.get("framework_base") is not None
            or provenance.get("initialization") is not None
            or any(
                _charged_lexists(root, f"{name}/{marker}")
                for marker in (".git", PROJECT_FILENAME)
            )
        ):
            continue
        node = _charged_lstat(root, path)
        if not stat.S_ISREG(node.st_mode) or node.st_nlink != 1 or node.st_size:
            continue
        selected.add(path)
    return selected


# STARTER ACCEPTANCE ORACLE RULE (metadata owner, int12; for review). The
# 1.3.1 initializer writes exactly ONE verifier-owned acceptance oracle for its
# starter sample (``project_initialization._write_starter_acceptance_oracle``)
# at the FRAMEWORK-relative coordinate below; readers resolve it through
# ``component_acceptance.oracle_path`` -> ``framework_path(verification/
# acceptance)``, and the contained scaffold lists it as a framework state file
# (``project_scaffold_placement._STATE_FILES``). It is verifier INPUT, not a
# signed receipt: it moves byte-identical (from == to) as framework metadata,
# beside ``verification/current.json``'s history move. Admitted only when:
#   1. the coordinate is exactly ``_V131_STARTER_ORACLE`` (finite inventory of
#      one; no other ``verification/acceptance`` member, no name pattern);
#   2. ``verification`` and ``samples`` are CURRENTLY declared framework roots
#      (``_declared_placeholder_root``);
#   3. the observed bytes equal the project's OWN initialization-baseline
#      record for that coordinate (``provenance.initialization`` == observed
#      identity; an edited, foreign or unrecorded file is not admitted), with no
#      import/catalog/framework base record, outside the application partition,
#      a regular single-link file;
#   4. the bytes parse as ``component-acceptance-oracle@1`` naming the starter
#      Component ``hello-component``;
#   5. neither ``verification`` nor ``verification/acceptance`` is an
#      independent child in either layout (no ``.git``, root manifest or
#      ``litai/`` contained manifest in it).
# Anything else stays held as a typed ``owner_planning_pending`` blocker.
_V131_STARTER_ORACLE = "verification/acceptance/hello-component.json"
_STARTER_ORACLE_SCHEMA = "literate-ai/component-acceptance-oracle@1"
_STARTER_COMPONENT = "hello-component"
_INDEPENDENT_CHILD_MARKERS = (".git", PROJECT_FILENAME, "litai/" + PROJECT_FILENAME)


def _initializer_starter_oracle(root: Path, definition, files: dict) -> set[str]:
    path = _V131_STARTER_ORACLE
    row = files.get(path)
    provenance = (row or {}).get("provenance") or {}
    if (
        row is None
        or row.get("role") == "application"
        or not _declared_placeholder_root(definition, "verification")
        or not _declared_placeholder_root(definition, "samples")
        or provenance.get("initialization") is None
        or provenance.get("initialization") != row.get("identity")
        or provenance.get("imports")
        or provenance.get("catalog_base") is not None
        or provenance.get("framework_base") is not None
        # Finite independent-child protection in BOTH layouts: no ancestor
        # below the root may carry Git authority (directory or gitdir file),
        # a root manifest, or a canonical contained manifest.
        or any(
            _charged_lexists(root, f"{parent}/{marker}")
            for parent in ("verification", "verification/acceptance")
            for marker in _INDEPENDENT_CHILD_MARKERS
        )
    ):
        return set()
    node = _charged_lstat(root, path)
    if not stat.S_ISREG(node.st_mode) or node.st_nlink != 1:
        return set()
    _node, content, _mode = _file(root / path)
    if _identity(content) != row.get("identity"):
        return set()
    try:
        document = json.loads(content)
    except (ValueError, RecursionError):
        return set()
    if (
        type(document) is not dict
        or document.get("schema") != _STARTER_ORACLE_SCHEMA
        or document.get("component") != _STARTER_COMPONENT
    ):
        return set()
    return {path}


def _load_conversion_authority(root: Path):
    """The conversion authority store's optional record (one read owner)."""
    return FilesystemConversionAuthorityStore(root).load_optional()


def _load_lineage(root: Path):
    """The repository lineage store's record (one read owner)."""
    return FilesystemRepositoryLineageStore(root).load()


def _protected_retention_selection(root: Path):
    """§7.3 rev10 A3, BEFORE the inventory: a singleton occupied by the
    PROTECTED historical journal of a completed, host-anchored recovery is
    not a pending migration. Q is re-validated with the child-set rule, the
    singleton must be exactly Q and ``litai/`` exactly Q, Q-ancestors and
    U's anchored candidates (a LEGACY ROOT WITH PROTECTED RETENTION); a
    failure refuses typed. Returns the verified ``Retention`` (the caller
    plans under its A4 scope and binds it), or None on every other root
    (whose selection is then exactly as before)."""
    try:
        coordination = layout_coordination(root)
    except ProjectLayoutPlanError:
        return None  # refused again, in its original order, below
    if not _owner_call("os.path.lexists", os.path.lexists, coordination.journal):
        return None
    from literate_ai.adapters.project_layout_historical_retention import (
        classify,
        load_retention,
    )

    retention = load_retention(root, coordination)
    if retention is None:
        return None  # an ordinary pending journal: ``recovery_pending`` below
    classify(retention)
    return retention


def _protected_apply(root: Path, plan: dict):
    """The metadata owner's APPLY on a protecting root (a plan binding
    ``historical_protects``): the live host anchors must bind exactly what
    the plan bound, and Q is re-validated (rev3 I3, rev4 §4) BEFORE any
    write. Returns the verified ``Retention``; None on every other root (no
    read beyond the plan key). On Windows the member-wise placement runs
    inside the reservation's lock handoff (``_member_handoff``)."""
    if "historical_protects" not in plan:
        return None
    from literate_ai.adapters.project_layout_historical_recovery import (
        _fail as _historical_fail,
    )
    from literate_ai.adapters.project_layout_historical_retention import (
        retention_for,
        revalidate,
    )

    retention = retention_for(root)
    if retention.binding() != plan["historical_protects"]:
        _historical_fail("anchor_invalid", "the protecting anchors are not the plan's")
    revalidate(retention)
    return retention


def _member_handoff(reservation, source: Path, target: Path):
    """The Windows lock handoff around a WHOLE member-wise placement (or its
    member-wise inverse). The lock units are moved LAST and kept whole at ONE
    place (``_member_units``), so the framework lock set moves from
    ``source`` to ``target`` exactly as in the whole-directory rename: the
    reservation's ``moving`` records each lock's native file ID, releases the
    framework set and the root L3/L4 set (L1 and the root L2-legacy lock stay
    held), the units move, and the SAME native files are re-acquired at
    ``target`` level by level (S7) and re-proved before any further effect;
    a peer that took a lock in the window makes the timeout-0 re-acquisition
    refuse (journal retained). POSIX keeps the held descriptors across each
    unit's rename (``_rebase`` per unit): unchanged, no handoff."""
    if reservation is None or not _windows_lock_handoff():
        return nullcontext()
    return reservation.moving(source, target)


def protected_coordination(
    root: Path, coordination: LayoutCoordination, expected: str
) -> tuple[LayoutCoordination, object]:
    """A3 (rev3; DESIGN-AMENDMENT-7.5 §3.2): THIS plan's metadata journal
    coordinate. On a root a completed historical recovery U protects (the
    singleton is U's retained Q and the host anchors say so), the journal is
    ``<git-admin>/literate-layout-migration-<d(V)>``, derived from the plan
    identity ``expected`` and disjoint from the singleton and every candidate
    coordinate of U; the returned retention is the verified protection. On
    every other root the coordination is returned unchanged (no read of the
    host state when the singleton is absent) with ``None``."""
    if not os.path.lexists(coordination.journal):
        return coordination, None
    from literate_ai.adapters.project_layout_historical_retention import (
        load_retention,
        v_journal_coordinate,
    )

    retention = load_retention(Path(root), coordination)
    if retention is None:
        return coordination, None
    return (
        replace(coordination, journal=v_journal_coordinate(retention, expected)),
        retention,
    )


def protected_journals(root: Path, coordination: LayoutCoordination) -> list:
    """The LIVE metadata journals of fresh plans on a protecting root (A3),
    each found by its decoded plan identity and admitted ONLY when its name
    is exactly the coordinate derived from that identity
    (``v_journal_coordinate``). U's exact Q and anchored candidates (A4) and
    this owner's rolled-back archives are not plans. Anything else carrying
    the prefix refuses typed (never ignored, never adopted). Returns
    ``[(LayoutCoordination, identity)]``; None when the root is not
    protecting."""
    if not os.path.lexists(coordination.journal):
        return None
    from literate_ai.adapters.project_layout_historical_retention import (
        V_JOURNAL_PREFIX,
        excluded,
        load_retention,
        v_journal_coordinate,
    )

    retention = load_retention(Path(root), coordination)
    if retention is None:
        return None
    rolled = coordination.rolled_back(0).name.removesuffix("0")
    found = []
    for name in sorted(os.listdir(coordination.container)):
        if not name.startswith(V_JOURNAL_PREFIX) or name.startswith(rolled):
            continue
        if excluded(retention, "git-admin", name):
            continue
        path = coordination.container / name
        try:
            identity = json.loads(_file(path / "intent.json")[1])["plan"][
                "plan_identity"
            ]
            if type(identity) is not str:
                raise ValueError("journal identity is not a string")
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise ProjectLayoutPlanError(
                "recovery_conflict", f"foreign metadata journal coordinate: {name}"
            ) from exc
        if v_journal_coordinate(retention, identity) != path:
            _fail("recovery_conflict", f"metadata journal is not at its plan: {name}")
        found.append((replace(coordination, journal=path), identity))
    return found


MEMBER_PLACEMENT = "member-placement.json"
MEMBER_PLACEMENT_SCHEMA = "literate-ai/layout-member-placement@1"


def _shared_targets(root: Path, plan: dict, retention) -> dict:
    """A5: the created-directory targets that are LIVE retained Q-ancestors
    (shared, never created; each bound to its anchored Q row by
    ``shared_row``). Every other target (created directory or placed file)
    must be absent and disjoint from Q; refused typed otherwise."""
    from literate_ai.adapters.project_layout_historical_retention import (
        effect_problems,
        shared_row,
    )

    shared = {}
    for target in sorted(created_directory_sources(plan)):
        if os.path.lexists(root / target):
            shared[target] = shared_row(retention, target)
    for target in [
        *created_directory_sources(plan),
        *("litai/" + path for path in plan["move"]),
    ]:
        if target in shared:
            continue
        found = effect_problems(retention, target)
        if found or os.path.lexists(root / target):
            _fail(
                "retained_target_conflict",
                "; ".join(found[:20]) or f"a planned target exists: {target}",
            )
    return shared


def _member_units(future: Path, shared: dict, locks=()) -> list[dict]:
    """The exclusive placement units of the staged ``future`` under the shared
    Q-ancestors: every child of a shared directory that is not itself shared
    moves as ONE unit (a single-link file, or a whole V-created subtree).
    Units holding this owner's lock coordinates (``locks``, future-relative)
    are placed LAST, so an interrupted placement leaves the lock set whole at
    one coordinate whenever no lock unit has moved."""
    units = []

    def walk(relative: str) -> None:
        base = future / relative if relative else future
        for name in sorted(os.listdir(base)):
            sub = f"{relative}/{name}" if relative else name
            target = "litai/" + sub
            info = os.lstat(future / sub)
            if target in shared:
                if not stat.S_ISDIR(info.st_mode):
                    _fail("retained_target_conflict", f"shared target is a file: {sub}")
                walk(sub)
                continue
            if stat.S_ISDIR(info.st_mode):
                kind = "directory"
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                kind = "file"
            else:
                _fail("recovery_conflict", f"unplaceable staged member: {sub}")
            units.append(
                {
                    "path": target,
                    "kind": kind,
                    "node": [info.st_dev, info.st_ino, info.st_mode],
                }
            )

    walk("")

    def holds_lock(row) -> bool:
        relative = row["path"].removeprefix("litai/")
        return any(
            lock == relative or lock.startswith(relative + "/") for lock in locks
        )

    return sorted(units, key=holds_lock)  # stable: lock units last


def _intent_identity(intent: dict) -> str:
    """The journal intent's own identity: the canonical identity of the
    intent WITHOUT its ``identity`` field (``_journal`` returns the intent
    with that field; ``_load_journal`` pops it), so the apply and the
    recovery bind the same value."""
    return canonical_identity(
        {key: value for key, value in intent.items() if key != "identity"}
    ).uri


def _read_member_placement(journal: Path, root: Path, intent: dict) -> dict | None:
    """This journal's own member placement record (decoded, bound to the
    project and the intent identity); None when no unit was ever placed."""
    path = journal / MEMBER_PLACEMENT
    if not os.path.lexists(path):
        return None
    try:
        value = json.loads(_file(path)[1])
        units = value["units"]
        if (
            value["schema"] != MEMBER_PLACEMENT_SCHEMA
            or value["project"] != str(root)
            or value["journal_identity"] != _intent_identity(intent)
            or type(units) is not list
            or any(
                type(row) is not dict
                or set(row) != {"path", "kind", "node"}
                or row["kind"] not in {"file", "directory"}
                or not str(row["path"]).startswith("litai/")
                or row["path"] in intent["retained_shared"]
                or type(row["node"]) is not list
                or len(row["node"]) != 3
                or not all(type(item) is int for item in row["node"])
                for row in units
            )
        ):
            raise ValueError("member placement does not bind this journal")
        for row in units:
            canonical_relative_posix_path(row["path"], label="placement unit")
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the member placement record is invalid"
        ) from exc
    return value


def _unit_node(path: Path) -> list | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    return [info.st_dev, info.st_ino, info.st_mode]


def _move_unit(source: Path, target: Path, row: dict, *, namespace=None) -> None:
    mover = (
        publish_directory_between_owned_parents_exclusive
        if row["kind"] == "directory"
        else move_file_between_owned_parents_exclusive
    )
    with _scope(namespace, source, target):
        mover(
            source,
            target,
            expected_source=tuple(row["node"]),
            expected_source_parent=directory_node(source.parent),
            expected_destination_parent=directory_node(target.parent),
        )
    if _unit_node(target) != list(row["node"]) or os.path.lexists(source):
        _fail("recovery_conflict", f"placement unit changed in flight: {row['path']}")
    _flush(source.parent)
    _flush(target.parent)


def placed_member_names(units, upto: int | None = None) -> dict:
    """V's names admitted to the child-set rule: the placement units (from
    this journal's own record), by parent directory."""
    names: dict = {}
    for row in units[: len(units) if upto is None else upto]:
        parent, _, name = row["path"].rpartition("/")
        names.setdefault(parent, []).append(name)
    return {parent: sorted(found) for parent, found in names.items()}


def protected_member_names(root: Path, coordination, expected: str) -> dict:
    """V's names in protected directories, decoded from V's metadata
    journal's OWN member placement record (live or archived): the witnessed
    source a LATER V admits through (never an observation)."""
    live, _retention = protected_coordination(root, coordination, expected)
    journal = live.journal
    if not os.path.lexists(journal):
        journal = history_path(root, expected)
    journal, intent = _load_journal(live, expected, journal)
    if "retained_shared" not in intent:
        return {}
    record = _read_member_placement(journal, root, intent)
    if record is None:
        _fail("recovery_conflict", "the protected placement has no member record")
    return placed_member_names(record["units"])


def _place_members(
    root: Path, journal: Path, intent: dict, retention, reservation, namespace=None
) -> None:
    """A5 member-wise placement into the retained ``litai/`` (replaces the
    whole ``future`` rename on a protecting root). The units are recorded in
    the journal (exclusive, fsynced) BEFORE the first effect; before EACH unit
    the A5 disjointness proof and the child-set rule run (``require_effect``)
    with V's already-placed units admitted from that record; each unit moves
    by an exclusive no-replace rename with its expected node and parents.
    Held lock descriptors follow their unit (POSIX)."""
    from literate_ai.adapters.project_layout_historical_retention import (
        require_effect,
    )

    future = journal / "future"
    if list(directory_node(future)) != intent["future_node"]:
        _fail("recovery_conflict", "the staged future changed")
    units = _member_units(
        future,
        intent["retained_shared"],
        [lock.relative_to(future).as_posix() for lock in _known_locks(root, future)],
    )
    record = {
        "schema": MEMBER_PLACEMENT_SCHEMA,
        "project": str(root),
        "journal_identity": _intent_identity(intent),
        "units": units,
    }
    # Complete-or-absent: a staged record is fsynced, then linked to its
    # final name with no replacement (``os.link`` refuses an existing name),
    # so a crash never leaves a partial record (absent: no unit moved).
    # Every byte or a typed refusal (short writes, EINTR), never a partial
    # record linked (``_write_complete_or_absent``).
    _write_complete_or_absent(journal, MEMBER_PLACEMENT, record)
    with _member_handoff(reservation, future, root / "litai"):
        for index, row in enumerate(units):
            require_effect(
                retention, row["path"], v_created=placed_member_names(units, index)
            )
            source = future / Path(row["path"]).relative_to("litai")
            target = root / row["path"]
            _move_unit(source, target, row, namespace=namespace)
            reservation._rebase(source, target)
    _require_shared_unchanged(root, intent)


def _require_shared_unchanged(root: Path, intent: dict) -> None:
    for path, shared in intent["retained_shared"].items():
        node = _unit_node(root / path)
        if node is None or node[:2] != list(shared["node"])[:2]:
            _fail("retained_member_changed", f"shared directory replaced: {path}")


def _unplace_members(
    root: Path, journal: Path, intent: dict, retention, reservation, namespace=None
) -> None:
    """Member-wise rollback (A5): every recorded unit, in reverse order, is
    either still in ``future`` (never placed: nothing to do) or at its
    ``litai/`` target with its RECORDED node (moved back by the exclusive
    mover); both, neither or another node refuses typed. Shared directories
    are never moved or removed. Resumable: each unit is decided from live
    native state against the journal's own record."""
    record = _read_member_placement(journal, root, intent)
    if record is None:
        return
    from literate_ai.adapters.project_layout_historical_retention import (
        require_effect,
    )

    future = journal / "future"
    units = record["units"]
    with _member_handoff(reservation, root / "litai", future):
        for index in range(len(units) - 1, -1, -1):
            row = units[index]
            source = future / Path(row["path"]).relative_to("litai")
            target = root / row["path"]
            at_future, at_target = _unit_node(source), _unit_node(target)
            if at_target is None and at_future == row["node"]:
                continue
            if at_future is not None or at_target != row["node"]:
                _fail(
                    "recovery_conflict",
                    f"placement unit has foreign custody: {row['path']}",
                )
            require_effect(
                retention, row["path"], v_created=placed_member_names(units, index + 1)
            )
            _move_unit(target, source, row, namespace=namespace)
            if reservation is not None:
                reservation._rebase(target, source)
    _require_shared_unchanged(root, intent)


SUCCESSOR_RESIDUE = "successor-residue.json"
SUCCESSOR_RESIDUE_SCHEMA = "literate-ai/layout-successor-residue@2"


def _owned_stage_problem(journal: Path, staged: Path, data: bytes) -> str | None:
    """Why the stage a crash left at ``staged`` is NOT provably this write
    (None when it is). POSIX (unchanged): a single-link regular file, mode
    0600, owned by this process's user, holding exactly ``data``. Windows:
    ``st_mode`` is CPython's attribute mapping (0666 writable / 0444
    read-only; never a DACL), so the proof is native: the stage is opened
    as itself through a HELD handle below the held journal directory (no
    reparse point, a regular single-link file, its identity re-bound to its
    name), and the bytes and the NT security descriptor are read from that
    ONE handle: the owner SID must be this process token's user and the
    DACL must grant no other principal (``require_private``, the layout's
    NT privacy decision); the bytes must be exactly ``data``."""
    from literate_ai.adapters import project_layout_historical_native as native

    if not native.windows():
        info = os.lstat(staged)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or (hasattr(os, "getuid") and info.st_uid != os.getuid())
            or _file(staged)[1] != data
        ):
            return "unproven"
        return None
    from literate_ai.adapters.project_layout_historical_recovery import (
        HistoricalRecoveryError,
    )

    try:
        directory = native.open_node(journal, directory=True, code="recovery_conflict")
        try:
            _named, content, security = native.read_file(
                directory,
                staged.name,
                maximum=_MAX_FILE_BYTES,
                code="recovery_conflict",
            )
            native.require_private(
                security, code="recovery_conflict", label=staged.name
            )
        finally:
            native.close(directory)
    except (HistoricalRecoveryError, OSError) as exc:
        return f"no native proof ({exc})"
    return None if content == data else "other bytes"


def _write_complete_or_absent(journal: Path, name: str, record: dict) -> None:
    """Exclusive, fsynced record: staged (every byte written, then fsync),
    then linked to its final name with no replacement (``os.link`` refuses
    an existing name), so a crash never leaves a partial record. A stage
    left by a crash before the link is reused ONLY when it is provably this
    write (``_owned_stage_problem``: POSIX mode/uid/link facts, or on
    Windows the native held-handle, owner and DACL proof) holding exactly
    the bytes this owner derives again from the same proofs; anything else
    at the stage coordinate refuses typed (never removed)."""
    staged = journal / (name + ".stage")
    data = canonical_json_bytes(record) + b"\n"
    if os.path.lexists(staged):
        problem = _owned_stage_problem(journal, staged, data)
        if problem is not None:
            _fail(
                "recovery_conflict",
                f"an unproven stage occupies {staged.name} ({problem})",
            )
    else:
        descriptor = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = os.fstat(descriptor)
        try:
            # Every byte, or a typed refusal with NO link: a short write
            # continues from the first unwritten byte, an interrupted write
            # (EINTR) retries, a 0-byte write refuses, and the WRITTEN total
            # and the descriptor's size must both equal the record before the
            # fsync (fsync is durability, never proof of completeness).
            view, written = memoryview(data), 0
            while written < len(data):
                try:
                    count = os.write(descriptor, view[written:])
                except InterruptedError:
                    continue
                if type(count) is not int or count <= 0 or count > len(data) - written:
                    _fail("recovery_conflict", f"short write of {staged.name}")
                written += count
            if written != len(data) or os.fstat(descriptor).st_size != len(data):
                _fail("recovery_conflict", f"incomplete stage {staged.name}")
            os.fsync(descriptor)
        except BaseException:
            # This call's OWN descriptor is closed FIRST (Windows refuses to
            # delete a file this process still holds open: a sharing
            # violation), then this call's OWN exclusive stage (same node as
            # the creating descriptor) is removed, so the refusal leaves no
            # partial bytes and a later run writes afresh; any other node
            # (a foreign stage) stays untouched.
            os.close(descriptor)
            descriptor = None
            live = os.lstat(staged) if os.path.lexists(staged) else None
            if live is not None and (live.st_dev, live.st_ino) == (
                created.st_dev,
                created.st_ino,
            ):
                os.unlink(staged)
            raise
        finally:
            if descriptor is not None:
                os.close(descriptor)
    if _file(staged)[1] != data:
        _fail("recovery_conflict", f"stage {staged.name} does not hold the record")
    os.link(staged, journal / name)
    os.unlink(staged)
    _flush(journal)


def _shared_set(intent: dict) -> set[str]:
    return {"litai", *intent["retained_shared"]}


def _read_successor_residue(journal: Path, root: Path, intent: dict) -> dict | None:
    """This journal's own successor-residue relocation record (decoded,
    bound to the project and the intent identity); None when absent."""
    path = journal / SUCCESSOR_RESIDUE
    if not os.path.lexists(path):
        return None
    shared = _shared_set(intent)
    try:
        value = json.loads(_file(path)[1])
        units = value["units"]
        if (
            value["schema"] != SUCCESSOR_RESIDUE_SCHEMA
            or value["project"] != str(root)
            or value["journal_identity"] != _intent_identity(intent)
            or type(value["journals"]) is not list
            or type(units) is not list
            or not units
            or any(
                type(row) is not dict
                or set(row) != {"path", "kind", "node", "members"}
                or type(row["members"]) is not dict
                or not row["members"]
                or row["kind"] not in {"file", "directory"}
                or row["path"].rpartition("/")[0] not in shared
                or row["path"] in shared
                or type(row["node"]) is not list
                or len(row["node"]) != 3
                or not all(type(item) is int for item in row["node"])
                for row in units
            )
            or len({row["path"] for row in units}) != len(units)
        ):
            raise ValueError("successor residue does not bind this journal")
        for row in units:
            canonical_relative_posix_path(row["path"], label="residue unit")
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the successor residue record is invalid"
        ) from exc
    return value


def _residue_units(
    root: Path, intent: dict, names: set, placed: set, retention
) -> list[dict]:
    """The member-wise relocation units of successor residue in the SHARED
    ``litai``. ``names`` (relative to ``litai``) are exactly what the
    successors' OWN canonical residue decoders proved. A unit is the residue
    child directly below its deepest shared Q-ancestor; it must be wholly
    proven (itself and every descendant a decoded name), never a Q row,
    below one or an anchored candidate (A5), and a directory or a
    single-link regular file. A unit that IS a metadata placement unit (or
    inside one) travels with that unit (``_unplace_members``). Anything
    else refuses typed, before any write."""
    from literate_ai.adapters.project_layout_historical_retention import (
        effect_problems,
    )

    shared = _shared_set(intent)
    units = set()
    for name in sorted(names):
        full = (
            "litai/" + canonical_relative_posix_path(name, label="residue").as_posix()
        )
        if full in shared:
            _fail(
                "recovery_conflict",
                f"successor residue claims a shared directory: {full}",
            )
        parts = full.split("/")
        for index in range(2, len(parts) + 1):
            prefix = "/".join(parts[:index])
            if prefix not in shared:
                units.add(prefix)
                break
    rows = []
    for unit in sorted(units):
        if unit in placed or any(unit.startswith(path + "/") for path in placed):
            continue
        if any(path.startswith(unit + "/") for path in placed):
            _fail(
                "recovery_conflict", f"successor residue contains a placed unit: {unit}"
            )
        found = effect_problems(retention, unit)
        if found:
            _fail("retained_target_conflict", "; ".join(found[:20]))
        relative = unit.removeprefix("litai/")
        if relative not in names:
            _fail("recovery_conflict", f"successor residue unit is unproven: {unit}")
        try:
            info = os.lstat(root / unit)
        except FileNotFoundError:
            _fail("recovery_conflict", f"decoded successor residue vanished: {unit}")
        if stat.S_ISDIR(info.st_mode):
            kind = "directory"
            for current, dirs, files in os.walk(root / unit):
                for child in [*dirs, *files]:
                    member = (Path(current) / child).relative_to(root / "litai")
                    if member.as_posix() not in names:
                        _fail(
                            "recovery_conflict",
                            "successor residue unit holds an unproven member: "
                            f"litai/{member.as_posix()}",
                        )
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            kind = "file"
        else:
            _fail("recovery_conflict", f"unrelocatable successor residue: {unit}")
        rows.append(
            {
                "path": unit,
                "kind": kind,
                "node": [info.st_dev, info.st_ino, info.st_mode],
            }
        )
    return rows


def _successor_residue_plan(
    root: Path, journal: Path, intent: dict, retention, journals: tuple
) -> list[dict]:
    """§7.3 item 4: the residue COMPENSATED successors left in the shared
    ``litai`` (rolled-back journals, retained directories, issued
    coordination), relocated MEMBER-WISE into this journal's ``future`` at
    the same coordinates; no shared directory is ever moved.

    First use: each successor's OWN canonical residue decoder (and the
    output/config owner's) proves the names in the live ``litai`` under the
    protecting scope; the units are recorded (complete-or-absent, fsynced)
    BEFORE the first move. Resume: the record decides, and every unit is at
    exactly one of its two coordinates with its recorded node. After the
    relocation the SAME decoders re-prove the whole residue at ``future``
    (``_inspect`` with successors), so the record is a relocation schedule,
    never a substitute for the owners' proofs. No residue: ``[]``, no
    record, and the member-wise inverse is exactly as before."""
    from literate_ai.adapters.project_layout_historical_scope import protecting
    from literate_ai.adapters.project_layout_output_owner import (
        admit_output_config_residue,
    )

    existing = _read_successor_residue(journal, root, intent)
    if existing is not None:
        if existing["journals"] != [list(row) for row in journals]:
            _fail("recovery_conflict", "successor residue binds other successors")
        return existing["units"]
    record = _read_member_placement(journal, root, intent)
    placed = {row["path"] for row in (record or {"units": []})["units"]}
    with protecting(retention):
        names = set(_successor_residue(root, root / "litai", journals))
        names |= set(admit_output_config_residue(root, root / "litai"))
    if not names:
        return []
    units = _residue_units(root, intent, names, placed, retention)
    if not units:
        return []
    # Every member's facts as the owners' decoders proved them, bound in the
    # record: resume refuses in-place drift of bytes, mode, owner or ACL
    # (whatever each decoder's own depth) before any move.
    units = [{**row, "members": _member_facts(root, row["path"])} for row in units]
    # The child-set rule BEFORE the record: a foreign child no decoder
    # proved refuses here with nothing written.
    from literate_ai.adapters.project_layout_historical_retention import revalidate

    revalidate(retention, _residue_admitted(root, journal, intent, units))
    _write_complete_or_absent(
        journal,
        SUCCESSOR_RESIDUE,
        {
            "schema": SUCCESSOR_RESIDUE_SCHEMA,
            "project": str(root),
            "journal_identity": _intent_identity(intent),
            "journals": [list(row) for row in journals],
            "units": units,
        },
    )
    return units


def _residue_admitted(root: Path, journal: Path, intent: dict, units) -> dict:
    """V's names admitted to the child-set rule while residue relocates:
    this journal's own placement units and its recorded residue units."""
    record = _read_member_placement(journal, root, intent)
    admitted: dict = {}
    for row in [*(record or {"units": []})["units"], *units]:
        parent, _, name = row["path"].rpartition("/")
        admitted.setdefault(parent, set()).add(name)
    return {key: sorted(value) for key, value in sorted(admitted.items())}


def _proven_residue(root: Path, journals: tuple) -> set[str]:
    """The ORIGINAL successor owners' proof of the residue still in the live
    ``litai`` (each owner's canonical decoder: nodes, bytes, native security
    and closing membership of every recorded member), under the protecting
    scope. Run again before EVERY relocation move, so in-place drift after
    the record refuses typed with no move."""
    from literate_ai.adapters.project_layout_output_owner import (
        admit_output_config_residue,
    )

    names = set(_successor_residue(root, root / "litai", journals))
    names |= set(admit_output_config_residue(root, root / "litai"))
    return names


def _member_facts(root: Path, unit: str) -> dict:
    """Every member of one residue unit's subtree (``litai``-relative): its
    node (dev, ino, st_mode), the sha256 of a regular file's bytes (bounded
    read) and its complete native security identity (POSIX mode, owner,
    group and ACL xattrs; NT owner, group, control and raw DACL). A link or
    special file refuses. Directory timestamps are not facts."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    facts = {}
    for relative in sorted(_subtree(root, unit)):
        path = root / "litai" / relative
        info = os.lstat(path)
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            _fail("recovery_conflict", f"unsafe successor residue member: {relative}")
        digest = None
        if stat.S_ISREG(info.st_mode):
            digest = hashlib.sha256(_file(path)[1]).hexdigest()
        facts[relative] = {
            "node": [info.st_dev, info.st_ino, info.st_mode],
            "sha256": digest,
            "security": native_security_identity(path),
        }
    return facts


def _subtree(root: Path, unit: str) -> set[str]:
    relative = unit.removeprefix("litai/")
    found = {relative}
    if os.path.isdir(root / unit) and not os.path.islink(root / unit):
        for current, dirs, files in os.walk(root / unit):
            for child in [*dirs, *files]:
                found.add(
                    (Path(current) / child).relative_to(root / "litai").as_posix()
                )
    return found


def _relocate_residue(
    root: Path,
    journal: Path,
    intent: dict,
    units: list,
    retention,
    namespace=None,
    journals: tuple = (),
) -> None:
    """Each recorded residue unit from ``litai/<p>`` to ``future/<p>`` by the
    exclusive no-replace mover with its recorded node and both parents; a
    unit already at ``future`` with its node is done (resume). The receiving
    parent is the staged copy of the shared directory in ``future``.

    Before EACH move (first run and every resume): the original successor
    owners' decoders re-prove the unit's whole subtree in place
    (``_proven_residue``: bytes, nodes, native security, membership), then
    the A5 proof and the child-set rule with V's names admitted only from
    this journal's own records. Journal units (a unit holding
    ``intent.json``) move LAST, so every unit still in ``litai`` stays
    provable by its owner's journal until it has moved."""
    from literate_ai.adapters.project_layout_historical_retention import (
        require_effect,
    )
    from literate_ai.adapters.project_layout_historical_scope import protecting

    future = journal / "future"
    admitted = _residue_admitted(root, journal, intent, units)
    ordered = sorted(
        units,
        key=lambda row: (
            os.path.lexists(root / row["path"] / "intent.json")
            or os.path.lexists(
                future / Path(row["path"]).relative_to("litai") / "intent.json"
            ),
            row["path"],
        ),
    )
    for row in ordered:
        source = root / row["path"]
        target = future / Path(row["path"]).relative_to("litai")
        at_source, at_target = _unit_node(source), _unit_node(target)
        if at_source is None and at_target == row["node"]:
            continue
        if at_target is not None or at_source != row["node"]:
            _fail(
                "recovery_conflict",
                f"successor residue unit has foreign custody: {row['path']}",
            )
        parent = _unit_node(target.parent)
        if parent is None or not stat.S_ISDIR(parent[2]):
            _fail(
                "recovery_conflict",
                f"no staged shared directory receives the residue: {row['path']}",
            )
        with protecting(retention):
            proven = _proven_residue(root, journals)
        missing = _subtree(root, row["path"]) - proven
        if missing:
            _fail(
                "recovery_conflict",
                "successor residue is no longer its owner's proven residue: "
                + ", ".join(sorted("litai/" + name for name in missing)[:8]),
            )
        if _unit_node(source) != row["node"]:
            _fail("recovery_conflict", f"successor residue unit changed: {row['path']}")
        if _member_facts(root, row["path"]) != row["members"]:
            _fail(
                "recovery_conflict",
                f"successor residue unit changed in place: {row['path']}",
            )
        require_effect(retention, row["path"], v_created=admitted)
        _move_unit(source, target, row, namespace=namespace)
    _require_shared_unchanged(root, intent)


def _read_selection(
    root: Path,
    references: tuple[str, ...],
    place_forward_skills: bool,
    place_imported_catalogs: bool = False,
    place_release_policy: bool = False,
) -> tuple[dict, Path, dict]:
    retention = _protected_retention_selection(root)
    if retention is None:
        inventory = plan_project_layout(root)
    else:
        from literate_ai.adapters.project_layout_historical_scope import protecting

        with protecting(retention):
            inventory = plan_project_layout(root)
    snapshot = _owner_call(
        "projects.discover", ProjectConfigurationStore.discover, root
    )
    assert snapshot is not None
    root = snapshot.root
    coordination = layout_coordination(root)
    if inventory["framework_directory"] is not None:
        if (
            inventory["framework_directory"] != "litai"
            or not place_imported_catalogs
            or place_forward_skills
            or place_release_policy
        ):
            _fail(
                "migration_profile",
                "contained continuation requires only --place-imported-catalogs",
            )
        from literate_ai.adapters.project_layout_planning import (
            plan_contained_catalog_continuation,
        )

        plan, selection = plan_contained_catalog_continuation(root, references)
        return plan, coordination, {"catalog_continuation": selection}
    if retention is None and _owner_call(
        "os.path.lexists", os.path.lexists, coordination.journal
    ):
        _fail("recovery_pending", "inspect or recover the existing migration journal")
    files = {item["path"]: item for item in inventory["members"]}
    required = _required_sources(files)
    if not required <= files.keys():
        _fail(
            "migration_profile",
            "required retained-project producer records are missing",
        )
    project = _owner_call("projects.load_project", load_project, root)
    if required is _REQUIRED_SOURCES:
        state = _owner_call(
            "conversion_authority.load", _load_conversion_authority, root
        )
        if state is None or state.project_id != snapshot.definition.project_id:
            _fail("migration_profile", "conversion authority does not own this project")
        _require_qualified_parity(
            _owner_call(
                "retained_harness_receipts.load_retained_documents",
                _load_retained_documents,
                project,
            )
        )
    elif inventory.get("application_partition") != "generated":
        # Positive generated provenance is missing (for example a converted
        # project whose conversion records were lost): never bypass parity.
        _fail(
            "conversion_provenance",
            "generated admission requires positive generated initializer "
            "provenance; converted provenance requires its conversion records",
        )
    parent, lineage = _owner_call("repository_lineage.load", _load_lineage, root)
    if _IMPORTS in files:
        _contained_catalog_records(json.loads(_file(root / _IMPORTS)[1]))
    else:
        bases = _owner_call("update_merge.bases", UpdateBases, root, observe_once=True)
        if (
            parent.mode.value != "root"
            or bases.scopes["catalog"]
            or bases.sources
            or place_forward_skills
            or place_imported_catalogs
        ):
            _fail(
                "migration_profile",
                "missing catalog provenance permits only root metadata placement "
                "without catalog history",
            )
    definition = snapshot.definition
    receipt = definition.test_receipt
    if receipt == _LEGACY_RECEIPT:
        policy = definition.test_receipt_policy
        if policy is None and required is _REQUIRED_SOURCES:
            _fail("migration_profile", "retained receipt requires its producer policy")
        if receipt in files:
            old = _file(root / receipt)[1]
            tracked, envelope = _parse_tracked(
                old, code="project.layout.receipt_invalid", label="legacy receipt"
            )
            # A generated receipt moves as history only; it is never re-signed
            # and binds its project. A declared policy must still match it.
            if (
                tracked.project_id != definition.project_id
                or (
                    policy is not None and _policy_mismatch(policy, tracked) is not None
                )
                or _canonical_tracked_bytes(tracked, envelope) != old
            ):
                _fail("receipt_invalid", "legacy receipt does not bind its producer")
        definition = replace(definition, test_receipt="litai/" + receipt)
    skill_coordinates, rewritten, catalog_blockers = {}, {}, []
    if place_forward_skills and place_imported_catalogs:
        _fail("migration_profile", "select one catalog placement scope")
    if place_forward_skills or place_imported_catalogs:
        skill_coordinates, rewritten, catalog_blockers = plan_forward_skill_placement(
            snapshot,
            lineage,
            files,
            read_file=lambda relative: _file(root / relative)[1],
            include_related=place_imported_catalogs,
        )
        definition = replace(
            definition, skill_roots=(*definition.skill_roots, CONTAINED_SKILL_ROOT)
        )
        for kind, primary in CATALOG_PLACEMENT_ROOTS.items():
            if kind == "skill":
                continue
            candidates = (primary, "samples") if kind == "component" else (primary,)
            placed_roots = tuple(
                f"litai/{name}"
                for name in candidates
                if any(path.startswith(name + "/") for path in skill_coordinates)
            )
            if placed_roots:
                field = f"{kind}_roots"
                definition = replace(
                    definition, **{field: (*getattr(definition, field), *placed_roots)}
                )
    selected = (set(_SOURCES) & files.keys()) | set(skill_coordinates)
    selected |= _initializer_placeholders(root, snapshot.definition, files)
    selected |= _initializer_starter_oracle(root, snapshot.definition, files)
    if receipt == _LEGACY_RECEIPT and receipt in files:
        selected.add(_LEGACY_RECEIPT)
    if place_release_policy:
        from literate_ai.project_releases import (
            ProjectReleaseError,
            ReleasePolicy,
            current_release_version,
        )

        try:
            policy = ReleasePolicy.from_dict(
                json.loads(_file(root / _LEGACY_RELEASE_POLICY)[1])
            )
            current_release_version(root, policy)
        except (OSError, ValueError, ProjectReleaseError) as exc:
            _fail(
                "release_policy_placement",
                f"cannot place the declared release policy: {exc}",
            )
        selected.add(_LEGACY_RELEASE_POLICY)
        external_paths = {
            policy.changelog_path,
            *policy.documentation_authority_paths,
            *(
                item.path
                for item in (policy.version_authority, *policy.version_mirrors)
            ),
        } - {PROJECT_FILENAME}
        if external_paths & selected:
            _fail(
                "release_policy_placement",
                "a released external file would move out of its declared path",
            )
        typed_gate = policy.gate_argv[:2] == ("litai", "test")
        if any(
            Path(arg).as_posix() in selected
            or (Path(arg) / "component.md").as_posix() in selected
            for index, arg in enumerate(policy.gate_argv)
            if not (typed_gate and index == 2)
        ):
            _fail(
                "release_policy_placement",
                "release gate references a moved path outside its Component argument",
            )
    sources = _ordered_sources(selected)
    rewritten[PROJECT_FILENAME] = serialize_project_configuration(
        _contained_output_requirements(replace(definition, framework_directory="litai"))
    )
    moves = {
        path: {
            "from": files[path]["identity"],
            "to": _identity(rewritten[path])
            if path in rewritten
            else files[path]["identity"],
            "mode": files[path]["mode"],
        }
        for path in sources
    }
    edits, new_documents, required_references = _documentation_edits(
        project, references, files, moves, catalog_paths=place_imported_catalogs
    )
    reference_bases = _reference_framework_base_transition(
        root, files, rewritten, edits, new_documents
    )
    if reference_bases is not None:
        checkpoint = ".literate/update-bases.json"
        rewritten[checkpoint] = reference_bases
        moves[checkpoint]["to"] = _identity(reference_bases)
    _require_worktree_members(root, (*moves, *edits))
    result = {
        "schema": SCHEMA,
        "reference_edits": edits,
        "blocked_references": required_references,
        "applicable": not required_references,
        "project": str(root),
        "project_id": snapshot.definition.project_id,
        "root_node": list(directory_node(root)),
        "inventory_identity": inventory["plan_identity"],
        "git_state": inventory["git_state"],
        # Project-scoped coordination (G5): Git toplevel, Git subdirectory
        # (prefix-scoped index plus HEAD) or no Git (native root custody).
        "coordination_scope": coordination.scope,
        "scope": (
            "legacy retained metadata and imported catalog placement"
            if place_imported_catalogs
            else "legacy retained metadata and imported forward Skill placement"
            if skill_coordinates
            else "legacy retained manifest and producer-record placement"
        ),
        "move": moves,
        "held": [
            {
                "path": item["path"],
                "role": item["role"],
                "disposition": item["decision"],
                "identity": item["identity"],
                "mode": item["mode"],
            }
            for item in inventory["members"]
            if item["path"] not in moves
        ],
        "remaining": [
            item for item in inventory["blockers"] if item["path"] not in moves
        ],
        "topology": inventory["topology"],
        "observed_scopes": inventory["observed_scopes"],
        "opaque_scopes": inventory["opaque_scopes"],
        "parent_census": inventory["parent_census"],
        "forward_skill_placements": {
            k: v
            for k, v in skill_coordinates.items()
            if k.startswith("skills/specification-to-source/")
        },
        **(
            {
                "catalog_placements": skill_coordinates,
                "catalog_placement_blockers": catalog_blockers,
            }
            if place_imported_catalogs
            else {}
        ),
        **(
            {"release_policy_coordinate": f"litai/{_LEGACY_RELEASE_POLICY}"}
            if place_release_policy
            else {}
        ),
        "receipt_coordinate": definition.test_receipt,
        "receipt_renewal_required": True,
        "full_containment": False,
        "writes": False,
    }
    if retention is not None:
        # §7.3 rev10 §3.6: bound ONLY on a protecting root (d(U) and U's
        # anchor identities); every other plan identity is unchanged.
        result["historical_protects"] = retention.binding()
    result["plan_identity"] = canonical_identity(result).uri
    return result, coordination, {"rewritten": rewritten, "edits": new_documents}


def plan_legacy_layout_migration(
    selected: Path,
    references: tuple[str, ...],
    *,
    place_forward_skills: bool,
    place_imported_catalogs: bool = False,
    place_release_policy: bool = False,
) -> dict:
    return _read_selection(
        selected,
        references,
        place_forward_skills,
        place_imported_catalogs,
        place_release_policy,
    )[0]


def _contained_output_requirements(definition):
    """S8 manifest requirements of the output/config owner.

    The contained manifest names the contained output coordinates that the
    output/config owner moves its state to: the profile log writer's
    ``log_dir`` (legacy ``logs`` -> ``litai/logs``) and the CodeGraph
    source-intelligence artifact (legacy ``.codegraph/codegraph.db`` or
    ``codegraph.db`` -> ``litai/codegraph.db``). Otherwise the writers would
    recreate root outputs after the move. Any other value is the project's
    own choice and is kept.
    """
    if definition.log_dir == "logs":
        definition = replace(definition, log_dir="litai/logs")
    policy = definition.source_intelligence
    if policy.provider_id == "codegraph-cli" and policy.artifact_path in {
        ".codegraph/codegraph.db",
        "codegraph.db",
    }:
        definition = replace(
            definition,
            source_intelligence=replace(policy, artifact_path="litai/codegraph.db"),
        )
    return definition


def _known_locks(root: Path, framework: Path) -> tuple[Path, ...]:
    identity = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
    return (
        framework / ".litai-locks" / identity / "lifecycle.lock",
        *(framework / path for path in _PRODUCER_LOCKS),
        framework / f".{PROJECT_FILENAME}.write.lock",
    )


_ALL_LEVELS = ("L2", "L3", "L4")


def _hold_framework_locks(
    held: ExitStack,
    root: Path,
    framework: Path,
    descriptors: dict | None = None,
    levels: tuple = _ALL_LEVELS,
) -> None:
    """Hold this owner's lock coordinates at ``levels``; record each held
    descriptor (for read-only security reads through the holder, never a
    second open). S7: a caller holding several coordinate sets acquires them
    LEVEL BY LEVEL (both L2, then L3s, then L4s; design §8.3)."""
    from literate_ai._lock_order import acquiring
    from literate_ai.adapters.lifecycle_lock import (
        held_lifecycle_descriptor,
        hold_lifecycle_lock_coordinate,
    )

    descriptors = {} if descriptors is None else descriptors
    lifecycle, *others = _known_locks(root, framework)
    if "L2" in levels:
        require_safe_directory(lifecycle.parent, allow_missing=True)
        # The lifecycle coordinate is held as a live original owner, so the
        # migration's own nested Component writes can borrow it.
        owner = held.enter_context(
            hold_lifecycle_lock_coordinate(lifecycle, operation="layout.migration")
        )
        descriptors[lifecycle] = held_lifecycle_descriptor(owner)

    # S7: ``_known_locks`` order is L2, producer records (L3), manifest (L4).
    *producers, manifest = others
    for path in others:
        if ("L4" if path is manifest else "L3") not in levels:
            continue
        require_safe_directory(path.parent, allow_missing=True)
        held.enter_context(acquiring("L4" if path is manifest else "L3", path))
        held.enter_context(
            exclusive_cache_lock(
                path,
                timeout_seconds=0,
                on_locked=lambda fd, path=path: descriptors.__setitem__(path, fd),
            )
        )


def _lock_file_identity(path: Path):
    from literate_ai._cache_lock import _Kernel32Windows
    from literate_ai._filesystem import stat_is_link_or_reparse

    named = path.lstat()
    if stat_is_link_or_reparse(named) or named.st_nlink != 1:
        _fail("recovery_conflict", f"held framework lock is unsafe: {path.name}")
    kernel = _Kernel32Windows()
    handle = kernel.open_reparse_aware(str(path))
    try:
        return kernel.file_identity(handle)
    finally:
        kernel.close(handle)


def _windows_lock_handoff() -> bool:
    """Windows cannot rename a directory holding the lock owners' handles."""
    return os.name == "nt"


class _Reservation:
    """Held current and framework-coordinate locks for one metadata step."""

    def __init__(
        self,
        root: Path,
        held: ExitStack,
        framework: Path,
        descriptors: dict | None = None,
        levels: tuple = _ALL_LEVELS,
    ) -> None:
        self._root, self._held, self._framework = root, held, framework
        self.descriptors = {} if descriptors is None else descriptors
        self._stack = ExitStack()
        held.enter_context(self._stack)
        # The ROOT coordinates' L3/L4 locks (``_reserve``): held in their own
        # stack so a Windows handoff can release and re-acquire them in
        # level order around the future set (S7, design §8.3).
        self._root_upper: ExitStack | None = None
        _hold_framework_locks(self._stack, root, framework, self.descriptors, levels)

    def hold(self, levels: tuple) -> None:
        """Acquire this reservation's remaining coordinates at ``levels``."""
        _hold_framework_locks(
            self._stack, self._root, self._framework, self.descriptors, levels
        )

    def _rebase(self, source: Path, target: Path) -> None:
        for path in [p for p in self.descriptors if p.is_relative_to(source)]:
            self.descriptors[target / path.relative_to(source)] = self.descriptors.pop(
                path
            )

    @contextmanager
    def moving(self, source: Path, target: Path):
        """Keep framework locks across the exclusive rename of their directory.

        POSIX holds them continuously (an open descriptor never blocks a
        rename). Windows refuses to rename a directory that contains a handle
        without FILE_SHARE_DELETE, and the shared lock owners deliberately open
        without it, so the locks are handed off: their native file IDs are
        recorded, they are released, the directory moves, and the SAME native
        files are re-acquired at the target before any further effect. The
        layout lease (L1) stays held throughout; a peer that took a lock in the
        handoff makes the timeout-0 re-acquisition refuse (journal retained).

        S7 order (design §8.3): the root L3/L4 locks are held ABOVE the
        future set's L2, so re-acquiring the future set while they stay held
        would be an inversion (L2 after L4; the enforced ledger refuses it).
        The handoff therefore also releases the root L3/L4 set (native IDs
        recorded; L1 and the root L2-legacy lock stay held), then re-acquires
        LEVEL BY LEVEL: target L2, root L3 + target L3, root L4 + target L4,
        each re-proved by native file ID after the re-acquisition.
        """
        if not _windows_lock_handoff() or source != self._framework:
            yield
            if source == self._framework:
                # POSIX: the same held descriptors now name the target.
                self._rebase(source, target)
            return
        names = [path.relative_to(source) for path in _known_locks(self._root, source)]
        identities = {name: _lock_file_identity(source / name) for name in names}
        root_upper = self._root_upper
        root_identities = {}
        if root_upper is not None:
            root_identities = {
                path: _lock_file_identity(path)
                for path in _known_locks(self._root, self._root)[1:]
            }
            root_upper.close()
            for path in root_identities:
                self.descriptors.pop(path, None)
        self._stack.close()
        for path in [p for p in self.descriptors if p.is_relative_to(source)]:
            self.descriptors.pop(path)
        yield
        if list(_known_locks(self._root, target)) != [target / n for n in names]:
            _fail("recovery_conflict", "framework lock coordinates differ at target")

        def _prove():
            for name, identity in identities.items():
                if _lock_file_identity(target / name) != identity:
                    _fail("recovery_conflict", "framework lock changed during handoff")
            for path, identity in root_identities.items():
                if _lock_file_identity(path) != identity:
                    _fail("recovery_conflict", "root lock changed during handoff")

        _prove()
        self._framework, self._stack = target, ExitStack()
        self._held.enter_context(self._stack)
        if root_upper is not None:
            self._root_upper = ExitStack()
            self._held.enter_context(self._root_upper)
        _hold_framework_locks(
            self._stack, self._root, target, self.descriptors, ("L2",)
        )
        for level in ("L3", "L4"):
            if root_upper is not None:
                _hold_framework_locks(
                    self._root_upper, self._root, self._root, self.descriptors, (level,)
                )
            _hold_framework_locks(
                self._stack, self._root, target, self.descriptors, (level,)
            )
        _prove()


def _root_lock_candidates(root: Path) -> tuple[str, ...]:
    """The owner's ROOT-location lock coordinates and their parents."""
    coordinates = set()
    for lock in _known_locks(root, root):
        coordinates.add(lock.relative_to(root).as_posix())
        parent = lock.parent
        while parent != root:
            coordinates.add(parent.relative_to(root).as_posix())
            parent = parent.parent
    return tuple(sorted(coordinates))


@contextmanager
def _reserve(root: Path, future: Path):
    # F3: which ROOT-location lock coordinates this reservation itself
    # creates (absent before acquisition). Only those enter the journal's
    # custody record; a pre-existing coordinate is never claimed.
    created_root = tuple(
        path for path in _root_lock_candidates(root) if not os.path.lexists(root / path)
    )
    with ExitStack() as held:
        descriptors: dict = {}
        # S7 (§8.3): L2-legacy then L2-future, then both L3 sets, then both
        # L4 manifest locks; never a lower level after a higher one.
        _hold_framework_locks(held, root, root, descriptors, ("L2",))
        reservation = _Reservation(root, held, future, descriptors, ("L2",))
        reservation._root_upper = ExitStack()
        held.enter_context(reservation._root_upper)
        for level in ("L3", "L4"):
            _hold_framework_locks(
                reservation._root_upper, root, root, descriptors, (level,)
            )
            reservation.hold((level,))
        reservation.created_root = created_root
        yield reservation


def _held_lock_names(root: Path, framework: Path, base: Path) -> frozenset[str]:
    """Windows: lock files this owner holds are censused, never re-read."""
    if os.name != "nt":
        return frozenset()
    return frozenset(
        path.relative_to(base).as_posix() for path in _known_locks(root, framework)
    )


def _scope(namespace, source: Path, target: Path):
    return (
        namespace.mutation_parents(source.parent, target.parent)
        if namespace is not None
        else nullcontext()
    )


def _require_framework_git_boundary(root: Path, directory: Path) -> None:
    # The general observer omits the Git administration of its scan root. A
    # staged or placed framework directory is only eligible as ordinary data.
    if os.path.lexists(directory / ".git"):
        _fail(
            "git_boundary", "the framework directory gained independent Git authority"
        )
    if directory == root / "litai":
        _require_worktree_members(root, ("litai/" + PROJECT_FILENAME,))


# G8 / design §7.2: the successor owners whose RETAINED residue (rolled-back
# journal, retained coordination inodes, scaffolding) the metadata rollback
# may carry inside the placed directory, each ONLY through that owner's ONE
# canonical decoder of its own journal, bound to the EXPECTED step identity
# and verified against its RECORDED nodes (never a name or prefix scan).
# CLOSED dispatch: a fixed owner set resolved by explicit imports, each
# delegate pinned (function object and code) on first use; no caller- or
# plugin-supplied callback. Decoder: ``(root, base, plan_identity) ->
# set[str]`` of names relative to ``base`` (placed ``litai`` or ``future``).
# Renewal (renewal integration merge): ``admit_renewal_residue(root, base,
# expected)`` admits only the renewal journals bound to the EXPECTED renewal
# step identity, proved by each renewal owner's original decoders.
# Content (content merge, BATCH-PLAN "CONTENT->CORE RESIDUE"): the content
# owner's ``admit_content_step_residue(root, base, expected)`` examines ONLY
# the EXPECTED content step identity's canonical journal coordinates and
# decodes them with its one canonical decoder; unrelated history is never
# admitted.
# The set is the UNION of every registered successor owner (integration-3
# content merge); no delegate replaces another.
_SUCCESSOR_OWNERS = frozenset(
    {
        "catalog",
        "content",
        "finalization",
        "framework",
        "renewal",
        "source intelligence",
    }
)


def _residue_delegates():
    from literate_ai.adapters.project_layout_continuation import (
        admit_catalog_residue,
    )
    from literate_ai.adapters.project_layout_finalization_step import (
        admit_finalization_residue,
    )
    from literate_ai.adapters.project_layout_framework_transaction import (
        admit_framework_residue,
    )
    from literate_ai.adapters.project_layout_renewal_step import (
        admit_renewal_residue,
    )
    from literate_ai.adapters.project_layout_source_intelligence_step import (
        admit_source_index_residue,
    )
    from literate_ai.adapters.project_update_journal import (
        admit_content_step_residue,
    )

    return {
        "catalog": admit_catalog_residue,
        "content": admit_content_step_residue,
        "finalization": admit_finalization_residue,
        "framework": admit_framework_residue,
        "renewal": admit_renewal_residue,
        "source intelligence": admit_source_index_residue,
    }


# int17 (Codex: no trust on first use). Each successor owner REGISTERS its
# ORIGINAL residue decoder from its OWN module body while it is imported
# (``register_successor_residue``); the function object and its code are
# fixed there, never baselined at a callback. A registration from anywhere
# else, a second registration, an unknown owner, or a function that is not
# the owner module's own top-level decoder refuses typed. Every use
# re-proves the owner module still exposes exactly the registered function
# and code.
_RESIDUE_OWNERS = {
    "catalog": (
        "literate_ai.adapters.project_layout_continuation",
        "admit_catalog_residue",
    ),
    "content": (
        "literate_ai.adapters.project_update_journal",
        "admit_content_step_residue",
    ),
    "finalization": (
        "literate_ai.adapters.project_layout_finalization_step",
        "admit_finalization_residue",
    ),
    "framework": (
        "literate_ai.adapters.project_layout_framework_transaction",
        "admit_framework_residue",
    ),
    "renewal": (
        "literate_ai.adapters.project_layout_renewal_step",
        "admit_renewal_residue",
    ),
    "source intelligence": (
        "literate_ai.adapters.project_layout_source_intelligence_step",
        "admit_source_index_residue",
    ),
}
_RESIDUE_PINS: dict = {}


def register_successor_residue(owner, function):
    frame = sys._getframe(1)
    module_name, name = _RESIDUE_OWNERS.get(owner, (None, None))
    module = sys.modules.get(module_name) if module_name else None
    if (
        module is None
        or owner in _RESIDUE_PINS
        or frame.f_code.co_name != "<module>"
        or frame.f_globals is not vars(module)
        or type(function) is not types.FunctionType
        or vars(module).get(name) is not function
        or function.__module__ != module_name
        or function.__qualname__ != name
        or function.__code__.co_filename != module.__file__
    ):
        _fail("recovery_conflict", "successor residue registration refused")
    _RESIDUE_PINS[owner] = (function, function.__code__)


def _successor_residue(root: Path, base: Path, journals) -> set[str]:
    delegates = _residue_delegates()
    if set(delegates) != _SUCCESSOR_OWNERS or set(_RESIDUE_OWNERS) != (
        _SUCCESSOR_OWNERS
    ):
        _fail("recovery_conflict", "successor residue owners changed")
    for owner, fn in delegates.items():
        pinned = _RESIDUE_PINS.get(owner)
        if pinned is None or fn is not pinned[0] or fn.__code__ is not pinned[1]:
            _fail("recovery_conflict", "original successor residue decoder changed")
    admitted: set[str] = set()
    for owner, identity in journals:
        if owner in delegates:
            admitted |= delegates[owner](root, base, identity)
    return admitted


def _validate_successor_journals(journals) -> tuple:
    if type(journals) is not tuple or any(
        type(row) is not tuple
        or len(row) != 2
        or type(row[0]) is not str
        or type(row[1]) is not str
        for row in journals
    ):
        _fail("recovery_conflict", "successor journals must be (owner, identity)")
    return journals


def _inspect(
    root: Path,
    path: Path,
    files: dict,
    *,
    successors: bool = False,
    journals: tuple = (),
    overlay: dict | None = None,
    admitted: frozenset = frozenset(),
    retired: frozenset = frozenset(),
    parents: frozenset = frozenset(),
) -> None:
    _require_framework_git_boundary(root, path)
    _held_current()
    observed, _ = _capture(path, unread=_held_lock_names(root, path, path))
    _held_current()
    # int8 completed prefix: names a LATER owner's completed journal occupies
    # (its own canonical decoder proved each one) are that owner's, never
    # this owner's after-images.
    for name in admitted:
        observed.pop(name, None)
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    # A4 (§7.3, protecting scope ONLY): a member that is EXACTLY a protecting
    # U's Q row (or anchored candidate) in the shared ``litai/`` is never
    # this owner's after-image; without the scope this removes nothing.
    for name in [name for name in observed if retained_excluded(path / name)]:
        observed.pop(name)
    if successors:
        # The composer's successor steps (owner, bound identity): their own
        # canonical decoders admit exactly their recorded residue.
        for name in _successor_residue(root, path, journals):
            observed.pop(name, None)
        # G8 (rollback only): residue the output/config owner ISSUED inside
        # the placed directory is admitted only through that owner's ONE
        # canonical decoder of its journal custody records (native node,
        # bytes, security; exact journal membership). Anything unissued,
        # replaced, foreign or unknown stays in ``observed`` and refuses below
        # before any effect; with no issued journal nothing is admitted.
        from literate_ai.adapters.project_layout_output_owner import (
            admit_output_config_residue,
        )

        for name in admit_output_config_residue(root, path):
            observed.pop(name, None)
    if any(Path(name).name == ".git" for name in observed):
        _fail("git_boundary", "a nested framework path gained Git authority")
    # ``retired``: this owner's after-images a completed later owner MOVED
    # away (decoded mapping); they must be ABSENT now. ``parents``: their
    # recorded created parents this owner still holds by native node.
    expected = {
        name: (item["mode"], item["to"])
        for name, item in files.items()
        if name not in retired
    }
    expected.update(overlay or {})
    lock_names = {
        item.relative_to(path).as_posix() for item in _known_locks(root, path)
    }
    actual = {
        name: (item["mode"], item["identity"])
        for name, item in observed.items()
        if item["kind"] == "file" and name not in lock_names
    }
    allowed_directories = {
        ancestor.as_posix()
        for name in (*expected, *lock_names)
        for ancestor in Path(name).parents
        if ancestor != Path(".")
    } | set(parents)
    if actual != expected or any(
        name not in allowed_directories
        for name, item in observed.items()
        if item["kind"] == "directory"
    ):
        _fail(
            "recovery_conflict",
            "placed framework contains unexpected or changed members",
        )


def _guard_application(
    root: Path, plan: dict, *, placed: bool, before: dict | None = None
) -> dict:
    """Check scoped framework members and the bounded parent name censuses.

    The observation covers only the plan's framework scopes (G3). Application
    nodes outside them are never opened; their custody follows from the
    exclusive owner moves and from each visited parent's complete name census
    (design §9). Returns the census for the placed check.
    """
    census: dict[str, tuple[str, ...]] = {}
    _held_current()
    observed, _ = _capture(
        root,
        # Reviewed reference edits may target application documents that the
        # scoped observation otherwise never opens; their exact bytes are
        # bound by the plan, so they join the guarded set.
        selected_scopes=tuple(
            sorted({*plan["observed_scopes"], *plan["reference_edits"]})
        ),
        opaque_scopes=tuple(plan["opaque_scopes"]),
        census=census,
        # S4 (Windows): this owner's own held byte-range lock files are
        # censused, never re-read through a second handle.
        unread=_held_lock_names(root, root, root)
        | (_held_lock_names(root, root / "litai", root) if placed else frozenset()),
    )
    _held_current()
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    # A4 (§7.3, protecting scope ONLY): a FILE that is EXACTLY a protecting
    # U's Q row is absent from the plan's held set (the planner filtered its
    # members the same way). The planner's topology and parent name censuses
    # are taken BEFORE that filter, so directories and censuses stay raw on
    # both sides. Without the scope this removes nothing.
    for name in [
        name
        for name, item in observed.items()
        if item["kind"] != "directory" and retained_excluded(root / name)
    ]:
        observed.pop(name)
    ignored_locks = {
        path.relative_to(root).as_posix() for path in _known_locks(root, root)
    }
    ignored_parents = {
        parent.as_posix()
        for path in ignored_locks
        for parent in Path(path).parents
        if parent != Path(".")
    }

    def relevant(path: str) -> bool:
        return not (placed and (path == "litai" or path.startswith("litai/")))

    def coordination(directory: str, name: str) -> bool:
        path = name if directory == "." else f"{directory}/{name}"
        return census_excluded(directory, name) or path in ignored_locks

    files = {
        name: (item["mode"], item.get("identity"), item["kind"])
        for name, item in observed.items()
        if item["kind"] != "directory"
        and name not in ignored_locks
        and name not in ignored_parents
        and relevant(name)
    }
    required = {
        item["path"]: (
            item["mode"],
            item["identity"],
            "file" if item["identity"] is not None else "opaque",
        )
        for item in plan["held"]
        if item["path"] not in ignored_locks
        and item["path"] not in ignored_parents
        and item.get("role") != "nested project"
    }
    required.update(
        {
            item["path"]: (item["mode"], None, "git-boundary")
            for item in plan["held"]
            if item.get("role") == "nested project"
        }
    )
    if placed:
        required.update(
            {
                name: (item["mode"], item["to"], "file")
                for name, item in plan["reference_edits"].items()
            }
        )
    else:
        required.update(
            {
                name: (item["mode"], item["from"], "file")
                for name, item in (
                    *plan["move"].items(),
                    *plan["reference_edits"].items(),
                )
            }
        )
    directories = {
        name: item["mode"]
        for name, item in observed.items()
        if item["kind"] == "directory"
        and name not in ignored_parents
        and relevant(name)
    }
    required_directories = {
        item["path"]: item["mode"]
        for item in plan["topology"]
        if item["path"] not in ignored_parents | {"."}
        # A protecting root's planned topology holds the retained ``litai``
        # directories; once placed, ``litai`` is the framework's own scope
        # (checked by ``_inspect``). Elsewhere no planned topology row is
        # under ``litai`` (the planner refuses an occupied target).
        and relevant(item["path"])
    }
    names = {
        directory: frozenset(
            name for name in entries if not coordination(directory, name)
        )
        for directory, entries in census.items()
        if relevant(directory)
    }
    if placed:
        moved: dict[str, set[str]] = {}
        for path in plan["move"]:
            parent, _, name = path.rpartition("/")
            moved.setdefault(parent or ".", set()).add(name)
        expected = {
            directory: (entries - moved.get(directory, set()))
            | ({"litai"} if directory == "." else set())
            for directory, entries in (before or {}).items()
            # (a protecting root's retained ``litai`` censuses: see above)
            if relevant(directory)
        }
        census_matches = names == expected
        census_changed = sorted(
            directory
            for directory in {*names, *expected}
            if names.get(directory) != expected.get(directory)
        )
    else:
        observed_census = {
            directory: census_identity(entries) for directory, entries in names.items()
        }
        census_matches = observed_census == plan["parent_census"]
        census_changed = sorted(
            set(observed_census.items()) ^ set(plan["parent_census"].items())
        )
    if files != required or directories != required_directories or not census_matches:
        changed = sorted(
            {
                *(set(files.items()) ^ set(required.items())),
                *(set(directories.items()) ^ set(required_directories.items())),
            }
        )[:1]
        detail = (
            changed[0][0]
            if changed
            else f"parent name census of {census_changed[0]}"
            if census_changed
            else "a parent name census"
        )
        _fail(
            "plan_stale",
            f"application bytes or topology changed during migration: {detail}",
        )
    return names


def _move_file(
    source: Path,
    target: Path,
    item: dict,
    *,
    edited: bool = False,
    namespace=None,
) -> None:
    node, content, mode = _file(source)
    expected = (
        (item["edited_node"], item["to"]) if edited else (item["node"], item["from"])
    )
    if (node, _identity(content), mode) != (*expected, item["mode"]):
        _fail("recovery_conflict", f"legacy producer record changed: {source.name}")
    with _scope(namespace, source, target):
        move_file_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(node),
            expected_source_parent=directory_node(source.parent),
            expected_destination_parent=directory_node(target.parent),
        )
    if _file(target) != (node, content, mode):
        _fail("recovery_conflict", f"moved producer record changed: {source.name}")
    _flush(source.parent)
    _flush(target.parent)


def _move_directory(
    source: Path, target: Path, node: list[int], *, namespace=None
) -> None:
    with _scope(namespace, source, target):
        publish_directory_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(node),
            expected_source_parent=directory_node(source.parent),
            expected_destination_parent=directory_node(target.parent),
        )
    _flush(source.parent)
    _flush(target.parent)


def _journal(
    root: Path,
    coordination: LayoutCoordination,
    plan: dict,
    content: dict,
    namespace=None,
    retention=None,
) -> tuple[Path, dict]:
    # A5 (protecting root ONLY): the shared Q-ancestor targets, each bound to
    # its anchored Q row, proved BEFORE the journal is staged.
    shared = None if retention is None else _shared_targets(root, plan, retention)
    with tempfile.TemporaryDirectory(
        prefix="litai-layout-stage-", dir=coordination.container
    ) as stage:
        incoming = Path(stage) / "intent"
        incoming.mkdir(mode=0o700)
        (incoming / "original/.literate").mkdir(parents=True)
        future = incoming / "future"
        (future / ".literate").mkdir(parents=True)
        files = {}
        for path, item in plan["move"].items():
            node, old_content, mode = _file(root / path)
            if (_identity(old_content), mode) != (item["from"], item["mode"]):
                _fail("plan_stale", f"migration file changed after review: {path}")
            staged = content["rewritten"].get(path, old_content)
            (incoming / "original" / path).parent.mkdir(parents=True, exist_ok=True)
            (future / path).parent.mkdir(parents=True, exist_ok=True)
            _write(future / path, staged, mode)
            # The created copy's own native node (it survives the later
            # directory rename): successors normalize ONLY journal-declared
            # created nodes (S6 constraint 3).
            files[path] = {**item, "node": node, "placed_node": _file(future / path)[0]}
        edits = {}
        for path, item in plan["reference_edits"].items():
            node, old, mode = _file(root / path)
            if (_identity(old), mode) != (item["from"], item["mode"]):
                _fail("plan_stale", f"reference document changed after review: {path}")
            (incoming / "original" / path).parent.mkdir(parents=True, exist_ok=True)
            edited = incoming / "edited" / path
            edited.parent.mkdir(parents=True, exist_ok=True)
            _write(edited, content["edits"][path], mode)
            edits[path] = {**item, "node": node, "edited_node": _file(edited)[0]}
        future_nodes = _plan_created_directories(root, future, plan)
        if shared is not None:
            # A shared Q-ancestor is NOT created by this owner: its staged
            # counterpart stays in the journal's ``future`` and is never
            # placed; only the members below it move (A5).
            future_nodes = {
                target: node
                for target, node in future_nodes.items()
                if target not in shared
            }
        intent = {
            "schema": JOURNAL_SCHEMA,
            "edits": edits,
            "future_nodes": future_nodes,
            "plan": plan,
            "files": files,
            "future_node": list(directory_node(future)),
            # The claimed project-scoped container's native node, so its later
            # archival can refuse a replacement directory.
            "container_node": list(directory_node(coordination.container))
            if coordination.project_scoped
            else None,
            # The journal directory's own native node (the staged directory is
            # RENAMED to the journal coordinate, so the node survives): a
            # successor admits this journal only as its owner issued it.
            "journal_node": list(directory_node(incoming)),
        }
        if shared is not None:
            # Bound ONLY on a protecting root (every other intent keeps its
            # exact bytes): the A5 member-wise placement and its shared rows.
            intent["placement"] = "member-wise"
            intent["retained_shared"] = shared
        intent["identity"] = canonical_identity(intent).uri
        _write(incoming / "intent.json", canonical_json_bytes(intent) + b"\n")
        for directory, _, _ in os.walk(incoming, topdown=False):
            _flush(Path(directory))
        target = coordination.journal
        _move_directory(
            incoming, target, list(directory_node(incoming)), namespace=namespace
        )
        return target, intent


LOCK_CUSTODY = "lock-custody.json"
# int7: the ROOT-location rows the apply's reservation CREATED, recorded while
# held and BEFORE the first move, so a crash before placement completes still
# has the creating witness of its root lock coordinates (G8/core-16).
ROOT_LOCK_CUSTODY = "root-lock-custody.json"


LOCK_CUSTODY_SCHEMA = "literate-ai/layout-lock-custody@1"


def lock_custody_coordinates(root: Path, plan: dict) -> frozenset[str]:
    """The CLOSED, FINITE coordinate set of this owner's lock custody.

    The known lock endpoints under ``litai/`` plus their exact lock-only
    parents, excluding every directory the placement itself creates.
    """
    root = Path(root)
    created = {root / path for path in created_directory_sources(plan)}
    coordinates = set()
    for lock in _known_locks(root, root / "litai"):
        coordinates.add(lock.relative_to(root).as_posix())
        parent = lock.parent
        while parent != root / "litai" and parent not in created:
            coordinates.add(parent.relative_to(root).as_posix())
            parent = parent.parent
    # F3: the same owner's ROOT-location lock coordinates (held by its
    # reservation at the old root), with their lock-only parents: never a
    # directory that holds a moved source (``.literate``).
    sources = {
        parent.as_posix()
        for path in plan["move"]
        for parent in Path(path).parents
        if parent != Path(".")
    }
    for relative in _root_lock_candidates(root):
        if relative not in sources:
            coordinates.add(relative)
    return frozenset(coordinates)


def _lock_custody(
    root: Path, plan: dict, created_root: tuple = (), descriptors: dict | None = None
) -> dict:
    """Native custody of this owner's held lock files and their lock-only
    parents (directories the placement itself creates are declared, and
    validated, as created directories instead), bound to project and plan.

    ROOT-location coordinates (F3) are recorded only when this owner's own
    reservation created them (``created_root``)."""

    rows = {}
    for relative in sorted(lock_custody_coordinates(root, plan)):
        path = root / relative
        if not os.path.lexists(path):
            continue
        if not relative.startswith("litai/") and relative not in created_root:
            continue
        descriptor = (descriptors or {}).get(path)
        node = path.lstat() if descriptor is None else _held_witness(path, descriptor)
        # A lock file this owner HOLDS is read through its holder's
        # descriptor (a second Windows open without write sharing would
        # conflict with the held O_RDWR handle); shared-lock semantics are
        # untouched (metadata only, no read, seek or lock). Its node is the
        # ORIGINAL held identity (fstat), bound to the named path before and
        # after the security read, so a record never mixes a replacement
        # node with the held descriptor's security.
        security = _held_lock_security(path, descriptor)
        if descriptor is not None and (
            (lambda after: (after.st_dev, after.st_ino, after.st_mode))(
                _held_witness(path, descriptor)
            )
            != (node.st_dev, node.st_ino, node.st_mode)
        ):
            _fail("recovery_conflict", f"held lock {relative} changed during custody")
        rows[relative] = {
            "node": [node.st_dev, node.st_ino, stat.S_IMODE(node.st_mode)],
            "kind": "directory" if stat.S_ISDIR(node.st_mode) else "file",
            "security": security,
        }
    return {
        "schema": LOCK_CUSTODY_SCHEMA,
        "project": str(root),
        "plan_identity": plan["plan_identity"],
        "rows": rows,
    }


def _read_lock_custody(journal: Path, root: Path, plan: dict) -> dict | None:
    """The decoded record only (see ``_read_lock_custody_at``)."""
    return _read_lock_custody_at(journal, root, plan)[0]


def _read_lock_custody_at(
    journal: Path, root: Path, plan: dict
) -> tuple[dict | None, Path | None]:
    """This journal's own lock custody record, decoded and bound to project
    and plan; ``None`` when the journal never wrote one (a crash before
    placement completed)."""
    path = journal / LOCK_CUSTODY
    early = False
    if not os.path.lexists(path):
        # Crash before completion (int7): the early root-only record, if the
        # reservation wrote one; same decoder, root rows only.
        path, early = journal / ROOT_LOCK_CUSTODY, True
        if not os.path.lexists(path):
            return None, None
    try:
        value = json.loads(_file(path)[1])
        rows = value["rows"]
        if (
            value["schema"] != LOCK_CUSTODY_SCHEMA
            or value["project"] != str(root)
            or value["plan_identity"] != plan["plan_identity"]
            or type(rows) is not dict
            or not set(rows) <= lock_custody_coordinates(root, plan)
            or (early and any(name.startswith("litai/") for name in rows))
            or any(
                type(row) is not dict
                or row.get("kind") not in {"file", "directory"}
                or type(row.get("node")) is not list
                or len(row["node"]) != 3
                or not all(type(item) is int for item in row["node"])
                or type(row.get("security")) is not dict
                for row in rows.values()
            )
        ):
            raise ValueError("lock custody does not bind this journal")
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the lock custody record is invalid"
        ) from exc
    return value, path  # the SAME selected, validated coordinate


def _require_preexisting_root_locks(root: Path, journal: Path, plan: dict) -> None:
    """Core-16: never let the rollback's reservation CREATE a replacement for a
    ROOT lock coordinate that existed before this migration.

    The apply-time custody records exactly the root coordinates the apply's
    reservation created (F3). Every OTHER root coordinate in the closed set
    therefore existed before the apply; its original node must be back at its
    coordinate (the output/config owner restores what it retired) before the
    rollback reserves it. A missing one refuses typed before any write."""
    custody = _read_lock_custody(journal, root, plan)
    if custody is None:
        return
    for relative in sorted(lock_custody_coordinates(root, plan)):
        if relative.startswith("litai/") or relative in custody["rows"]:
            continue
        if not os.path.lexists(root / relative):
            _fail(
                "recovery_conflict",
                f"the pre-existing lock coordinate {relative} is missing; the "
                "rollback refuses to create a replacement node",
            )


def compensated_lock_coordinates(root: Path, expected: str) -> list[dict]:
    """The ROOT lock coordinates a ROLLED-BACK migration of plan ``expected``
    created and left in place (G8 retained coordination, design §7.3).

    Each row is reported only on its creating witness: the rolled-back
    journal's own ``lock-custody.json`` row (created by that apply's
    reservation, recorded with native node and security while held), and only
    while the live coordinate IS that node with that security. A replaced,
    changed or pre-existing coordinate is never reported."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    root = Path(root).absolute()
    coordination = layout_coordination(root)
    container = coordination.container
    if not os.path.lexists(container):
        return []
    prefix = coordination.rolled_back(0).name.removesuffix("0")
    rows = []
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    for name in sorted(os.listdir(container)):
        if not name.startswith(prefix):
            continue
        if retained_excluded(container / name):
            continue  # A4 (§7.3): exactly a protecting U's Q row
        journal = container / name
        try:
            require_safe_directory(journal)
            if str(journal.lstat().st_ino) != name.removeprefix(prefix):
                continue
            _, intent = _load_journal(coordination, expected, journal)
            if (
                intent["plan"]["project"] != str(root)
                or _file(journal / "rolled-back")[1] != b"rolled back\n"
            ):
                continue
        except (ProjectLayoutPlanError, OSError, ValueError):
            continue  # another plan's (or foreign) journal: not this witness
        # The witness is the EXACT record this decode selected and validated
        # (final or early-only), never a re-selection.
        custody, witness = _read_lock_custody_at(journal, root, intent["plan"])
        if custody is None:
            continue
        for relative, row in sorted(custody["rows"].items()):
            if relative.startswith("litai/"):
                continue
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
            rows.append(
                {
                    "path": relative,
                    "kind": kind,
                    "node": list(row["node"]),
                    "security": row["security"],
                    "owner": "metadata",
                    "witness": str(witness),
                }
            )
    return rows


def _held_witness(path: Path, descriptor: int) -> os.stat_result:
    """The held descriptor's fstat, refused unless the named path still IS
    that node (native file ID on Windows, (dev, ino) on POSIX)."""
    from literate_ai._cache_lock import _identity_matches

    opened = os.fstat(descriptor)
    named = path.lstat()
    if not _identity_matches(path, named, descriptor, opened) or (
        os.name != "nt"
        and (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino)
    ):
        _fail("recovery_conflict", f"held lock {path.name} was replaced")
    return opened


def _held_lock_security(path: Path, descriptor: int | None) -> dict:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
        native_security_identity_of_handle,
    )

    if descriptor is None:
        return native_security_identity(path)
    if os.name == "nt":
        import msvcrt

        return native_security_identity_of_handle(msvcrt.get_osfhandle(descriptor))
    return native_security_identity_of_handle(descriptor)


def created_directory_sources(plan: dict) -> dict[str, str]:
    """Each directory the placement CREATES under ``litai`` -> its source.

    The producer-planned policy of a created directory is its legacy source
    directory's (``litai`` <- the project root, ``litai/.literate`` <-
    ``.literate``, ...), so successors bind a real mode, never a wildcard.
    """
    directories = {"litai": "."}
    for path in plan["move"]:
        parent = Path(path).parent
        while parent != Path("."):
            directories["litai/" + parent.as_posix()] = parent.as_posix()
            parent = parent.parent
    return directories


def _plan_created_directories(root: Path, future: Path, plan: dict) -> dict:
    """Apply the planned directory modes and record each created node."""
    nodes = {}
    for target, source in sorted(
        created_directory_sources(plan).items(), key=lambda row: -len(row[0])
    ):
        created = future / Path(target).relative_to("litai")
        mode = stat.S_IMODE((root / source).lstat().st_mode)
        os.chmod(created, mode)
        nodes[target] = list(directory_node(created))
    return nodes


def _guard_git(root: Path, plan: dict) -> None:
    if [stat_identity_value(value) for value in directory_node(root)] != plan[
        "root_node"
    ] or _git_state(root) != plan["git_state"]:
        _fail(
            "plan_stale",
            "worktree root, HEAD or index changed; inspect before recovery",
        )


def _load_journal(
    coordination: LayoutCoordination, expected: str, journal: Path | None = None
) -> tuple[Path, dict]:
    journal = coordination.journal if journal is None else journal
    charge_access(journal)
    if not journal.is_dir():
        _fail("recovery_unavailable", "no retained migration intent exists")
    try:
        intent = json.loads(_file(journal / "intent.json")[1])
        if not isinstance(intent, dict):
            raise ValueError("journal intent must be an object")
        identity = intent.pop("identity")
        plan = intent["plan"]
        files = intent["files"]
        edits = intent.get("edits", {})
        if not all(isinstance(item, dict) for item in (plan, files, edits)):
            raise ValueError("journal records must be objects")
        comparable = {
            key: value for key, value in plan.items() if key != "plan_identity"
        }
        skill_coordinates = plan.get(
            "catalog_placements", plan.get("forward_skill_placements", {})
        )
        expected_paths = {*_SOURCES, _LEGACY_RECEIPT, *skill_coordinates}
        release_paths = (
            {_LEGACY_RELEASE_POLICY}
            if plan.get("release_policy_coordinate")
            == f"litai/{_LEGACY_RELEASE_POLICY}"
            else set()
        )
        expected_paths.update(release_paths)
        # The metadata owner's own finite initializer placeholders
        # (``_initializer_placeholders``): admitted only as exact empty bytes.
        placeholders = {name + "/.gitkeep" for name in _V131_PLACEHOLDER_ROOTS} & set(
            files
        )
        expected_paths.update(placeholders)
        # int12: the ONE starter acceptance oracle moves byte-identical.
        oracle = {_V131_STARTER_ORACLE} & set(files)
        expected_paths.update(oracle)
        if (
            any(
                files[path]["from"] != _EMPTY_IDENTITY
                or files[path]["to"] != _EMPTY_IDENTITY
                for path in placeholders
            )
            or any(files[path]["from"] != files[path]["to"] for path in oracle)
            or intent["schema"] != JOURNAL_SCHEMA
            or canonical_identity(intent).uri != identity
            or plan["plan_identity"] != expected
            or canonical_identity(comparable).uri != expected
            or not {*_required_sources(files), *skill_coordinates, *release_paths}
            <= set(files)
            <= expected_paths
            or any(files[path]["from"] != files[path]["to"] for path in release_paths)
            or set(files) != set(plan["move"])
            or any(
                source.split("/", 1)[0] not in CATALOG_SOURCE_ROOTS
                or destination != f"litai/{source}"
                or files[source]["from"] != files[source]["to"]
                for source, destination in skill_coordinates.items()
            )
        ):
            raise ValueError("journal bindings differ")
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "journal does not bind the acknowledged migration"
        ) from exc
    if set(edits) != set(plan.get("reference_edits", {})):
        _fail("recovery_conflict", "recorded reference edits differ from the plan")
    if (
        _LEGACY_RECEIPT in intent["files"]
        and plan.get("receipt_coordinate") != "litai/" + _LEGACY_RECEIPT
    ):
        _fail("recovery_conflict", "legacy receipt has no acknowledged destination")
    for name, rows in (("move", intent["files"]), ("reference_edits", edits)):
        for path, row in rows.items():
            canonical_relative_posix_path(path, label="journal member")
            if any(row.get(key) != value for key, value in plan[name][path].items()):
                _fail(
                    "recovery_conflict", f"recorded identities differ from plan: {path}"
                )
    return journal, intent


def _rollback(
    root: Path, directory: Path, intent: dict, namespace=None, journals: tuple = ()
) -> None:
    if "retained_shared" in intent:
        # A5 (protecting root): the member-wise inverse.
        return _rollback_protected(root, directory, intent, namespace, journals)
    plan, files = intent["plan"], intent["files"]
    edits = intent.get("edits", {})
    _guard_git(root, plan)
    _require_worktree_members(root, (*files, *edits))
    marker = directory / "rolled-back"
    if os.path.lexists(marker) and _file(marker)[1] != b"rolled back\n":
        _fail("recovery_conflict", "rollback completion marker changed")
    future = directory / "future"
    placed = root / "litai"
    visible = os.path.lexists(placed)
    current = placed if visible else future
    if list(directory_node(current)) != intent["future_node"]:
        _fail("recovery_conflict", "contained directory has foreign custody")

    def inspect_current():
        # int21 (B(2)): while THIS owner inspects successor residue carried
        # into its recorded future, it names only its plan identity; the
        # consumer's answer comes from ``recorded_future_literate``'s own
        # independent decode, never from this path or node.
        if visible:
            _inspect(root, current, files, successors=True, journals=journals)
            return
        token = _FUTURE_SCOPE.set((str(root), plan["plan_identity"]))
        try:
            _inspect(root, current, files, successors=True, journals=journals)
        finally:
            _FUTURE_SCOPE.reset(token)

    inspect_current()
    _require_preexisting_root_locks(root, directory, plan)
    with _reserve(root, current) as reservation:
        inspect_current()
        for path, item in files.items():
            old, backup = root / path, directory / "original" / path
            old_present, backup_present = os.path.lexists(old), os.path.lexists(backup)
            if old_present == backup_present:
                _fail("recovery_conflict", f"cannot select one original at {path}")
            node, data, mode = _file(old if old_present else backup)
            if (node, _identity(data), mode) != (
                item["node"],
                item["from"],
                item["mode"],
            ):
                _fail("recovery_conflict", f"original producer record changed: {path}")
        for path, item in edits.items():
            live, backup, edited = (
                root / path,
                directory / "original" / path,
                directory / "edited" / path,
            )
            backup_present = os.path.lexists(backup)
            live_present, staged_present = (
                os.path.lexists(live),
                os.path.lexists(edited),
            )
            if not backup_present and (not live_present or not staged_present):
                _fail("recovery_conflict", f"reference recovery cannot identify {path}")
            if backup_present and live_present == staged_present:
                _fail(
                    "recovery_conflict",
                    f"reference recovery found a collision at {path}",
                )
            original = backup if backup_present else live
            node, data, mode = _file(original)
            if (node, _identity(data), mode) != (
                item["node"],
                item["from"],
                item["mode"],
            ):
                _fail("recovery_conflict", f"original reference changed: {path}")
            node, data, mode = _file(edited if staged_present else live)
            if (node, _identity(data), mode) != (
                item["edited_node"],
                item["to"],
                item["mode"],
            ):
                _fail("recovery_conflict", f"edited reference changed: {path}")
        if visible:
            _inspect(root, placed, files, successors=True, journals=journals)
            with reservation.moving(placed, future):
                _move_directory(
                    placed, future, intent["future_node"], namespace=namespace
                )
        for path, item in edits.items():
            live, backup, edited = (
                root / path,
                directory / "original" / path,
                directory / "edited" / path,
            )
            if os.path.lexists(backup):
                if os.path.lexists(live):
                    _move_file(live, edited, item, edited=True, namespace=namespace)
                _move_file(backup, live, item, namespace=namespace)
        for path in _ordered_sources(files):
            backup = directory / "original" / path
            if os.path.lexists(backup):
                _move_file(backup, root / path, files[path], namespace=namespace)
        _guard_git(root, plan)
        if not os.path.lexists(marker):
            _write(marker, b"rolled back\n")
        elif _file(marker)[1] != b"rolled back\n":
            _fail("recovery_conflict", "rollback completion marker changed")
        _flush(directory)


def _restore_originals(
    root: Path, directory: Path, files: dict, edits: dict, namespace=None
) -> None:
    """The recorded originals' checks and inverse moves (``_rollback``'s own
    order: edits back, then every moved original back)."""
    for path, item in files.items():
        old, backup = root / path, directory / "original" / path
        old_present, backup_present = os.path.lexists(old), os.path.lexists(backup)
        if old_present == backup_present:
            _fail("recovery_conflict", f"cannot select one original at {path}")
        node, data, mode = _file(old if old_present else backup)
        if (node, _identity(data), mode) != (item["node"], item["from"], item["mode"]):
            _fail("recovery_conflict", f"original producer record changed: {path}")
    for path, item in edits.items():
        live, backup, edited = (
            root / path,
            directory / "original" / path,
            directory / "edited" / path,
        )
        backup_present = os.path.lexists(backup)
        live_present, staged_present = os.path.lexists(live), os.path.lexists(edited)
        if not backup_present and (not live_present or not staged_present):
            _fail("recovery_conflict", f"reference recovery cannot identify {path}")
        if backup_present and live_present == staged_present:
            _fail(
                "recovery_conflict", f"reference recovery found a collision at {path}"
            )
        node, data, mode = _file(backup if backup_present else live)
        if (node, _identity(data), mode) != (item["node"], item["from"], item["mode"]):
            _fail("recovery_conflict", f"original reference changed: {path}")
        node, data, mode = _file(edited if staged_present else live)
        if (node, _identity(data), mode) != (
            item["edited_node"],
            item["to"],
            item["mode"],
        ):
            _fail("recovery_conflict", f"edited reference changed: {path}")
    for path, item in edits.items():
        live, backup, edited = (
            root / path,
            directory / "original" / path,
            directory / "edited" / path,
        )
        if os.path.lexists(backup):
            if os.path.lexists(live):
                _move_file(live, edited, item, edited=True, namespace=namespace)
            _move_file(backup, live, item, namespace=namespace)
    for path in _ordered_sources(files):
        backup = directory / "original" / path
        if os.path.lexists(backup):
            _move_file(backup, root / path, files[path], namespace=namespace)


def _rollback_protected(
    root: Path, directory: Path, intent: dict, namespace=None, journals: tuple = ()
) -> None:
    """A5 member-wise rollback on a protecting root. Every recorded unit
    returns to the journal's ``future`` by its recorded node (``_unplace_
    members``), the shared Q-ancestors stay (never moved or removed), the
    owner's exact staged set is re-inspected in ``future``, then the
    recorded originals return exactly as ``_rollback`` returns them.
    Successor residue compensated successors left inside a SHARED retained
    directory is relocated member-wise into ``future`` first
    (``_successor_residue_plan``: proved by each successor's own decoder,
    recorded before the first move, re-proved at ``future``); any residue
    no decoder proves stays in place and refuses typed (the child-set rule
    or ``_residue_units``)."""
    from literate_ai.adapters.project_layout_historical_retention import (
        retention_for,
        revalidate,
    )
    from literate_ai.adapters.project_layout_historical_scope import protecting

    plan, files = intent["plan"], intent["files"]
    edits = intent.get("edits", {})
    retention = retention_for(root)
    if retention.binding() != plan.get("historical_protects"):
        _fail("anchor_invalid", "the protecting anchors are not the journal's")
    _guard_git(root, plan)
    _require_worktree_members(root, (*files, *edits))
    marker = directory / "rolled-back"
    if os.path.lexists(marker) and _file(marker)[1] != b"rolled back\n":
        _fail("recovery_conflict", "rollback completion marker changed")
    future = directory / "future"
    if list(directory_node(future)) != intent["future_node"]:
        _fail("recovery_conflict", "contained directory has foreign custody")
    record = _read_member_placement(directory, root, intent)
    placed = placed_member_names(record["units"]) if record is not None else {}
    # Item 4: residue compensated successors left in the shared litai,
    # proved by their OWN decoders (read-only, as ``_rollback`` inspects
    # before its reservation) and recorded before the first move; the
    # pre-check admits exactly this journal's recorded units.
    residue = (
        _successor_residue_plan(root, directory, intent, retention, journals)
        if journals
        else []
    )
    if residue:
        placed = _residue_admitted(root, directory, intent, residue)
    revalidate(retention, placed)
    # The lock coordinates are whole at ONE place (lock units are placed
    # last): litai when every lock unit moved, else the staged future.
    lock_units = {
        lock.relative_to(future).as_posix() for lock in _known_locks(root, future)
    }
    states = set()
    for row in (record or {"units": []})["units"]:
        relative = row["path"].removeprefix("litai/")
        if any(
            lock == relative or lock.startswith(relative + "/") for lock in lock_units
        ):
            states.add(_unit_node(root / row["path"]) is not None)
    if len(states) > 1:
        _fail(
            "recovery_conflict",
            "an interrupted member-wise placement split the lock coordinates",
        )
    framework = root / "litai" if states == {True} else future
    _require_preexisting_root_locks(root, directory, plan)
    with protecting(retention), _reserve(root, framework) as reservation:
        # Item 4: the recorded residue returns member-wise to ``future``
        # FIRST, so every later child-set check sees only Q and this
        # owner's recorded units.
        _relocate_residue(
            root, directory, intent, residue, retention, namespace, journals
        )
        _unplace_members(root, directory, intent, retention, reservation, namespace)
        if residue:
            # The SAME successor decoders re-prove the relocated residue at
            # ``future`` (the recorded-future scope names this journal).
            token = _FUTURE_SCOPE.set((str(root), plan["plan_identity"]))
            try:
                _inspect(root, future, files, successors=True, journals=journals)
            finally:
                _FUTURE_SCOPE.reset(token)
        else:
            _inspect(root, future, files)
        _restore_originals(root, directory, files, edits, namespace)
        _guard_git(root, plan)
        if not os.path.lexists(marker):
            _write(marker, b"rolled back\n")
        elif _file(marker)[1] != b"rolled back\n":
            _fail("recovery_conflict", "rollback completion marker changed")
        _flush(directory)
    revalidate(retention)


def apply_legacy_layout_migration(
    selected: Path,
    expected: str,
    *,
    acknowledge: bool,
    references: tuple[str, ...],
    place_forward_skills: bool,
    place_imported_catalogs: bool = False,
    place_release_policy: bool = False,
) -> dict:
    if not acknowledge:
        _fail("acknowledgement_required", "acknowledge the exact migration plan")
    snapshot = ProjectConfigurationStore.discover(selected)
    if snapshot is None:
        _fail("migration_profile", "no canonical legacy project is discoverable")
    root = snapshot.root
    coordination = layout_coordination(root)
    with hold_migration_namespaces(
        root, git_marker=not coordination.project_scoped
    ) as namespace:
        bind_coordination_custody(namespace, coordination)
        return _apply_legacy_layout_migration(
            root,
            expected,
            references,
            place_forward_skills,
            place_imported_catalogs,
            place_release_policy,
            namespace,
        )


def _apply_legacy_layout_migration(
    root,
    expected,
    references,
    place_forward_skills,
    place_imported_catalogs,
    place_release_policy,
    namespace,
):
    layout_coordination(root)
    with ProjectConfigurationStore.layout_lock(root):
        plan, coordination, content = _read_selection(
            root,
            references,
            place_forward_skills,
            place_imported_catalogs,
            place_release_policy,
        )
        if plan["plan_identity"] != expected:
            _fail("plan_stale", "migration inputs changed after review")
        retention = _protected_apply(root, plan)
        if not plan["applicable"]:
            _fail(
                "reference_authority", "review and authorize the listed reference edits"
            )
        if "catalog_continuation" in content:
            from literate_ai.adapters.project_layout_continuation import (
                apply_catalog_continuation,
            )

            return apply_catalog_continuation(content["catalog_continuation"], expected)
        guard = ExitStack()
        if retention is not None:
            # A3: THIS plan's own journal coordinate beside the retained
            # singleton; A4: the owner's scans exclude U's exact Q.
            from literate_ai.adapters.project_layout_historical_retention import (
                v_journal_coordinate,
            )
            from literate_ai.adapters.project_layout_historical_scope import (
                protecting,
            )

            coordination = replace(
                coordination, journal=v_journal_coordinate(retention, expected)
            )
        _claim_container(coordination, expected)
        journal, intent = _journal(
            root, coordination, plan, content, namespace, retention=retention
        )
        if retention is not None:
            # Entered here and closed by the ``with guard`` below.
            guard.enter_context(protecting(retention))
        future = journal / "future"
        try:
            with guard, _reserve(root, future) as reservation:
                # While HELD and before any move: the creating witness of the
                # ROOT lock coordinates this reservation created (int7), so a
                # crash before completion is compensated to the exact census.
                early = _lock_custody(
                    root, plan, reservation.created_root, reservation.descriptors
                )
                early["rows"] = {
                    name: row
                    for name, row in early["rows"].items()
                    if not name.startswith("litai/")
                }
                _write(
                    journal / ROOT_LOCK_CUSTODY,
                    canonical_json_bytes(early) + b"\n",
                )
                _guard_git(root, plan)
                census = _guard_application(root, plan, placed=False)
                _require_worktree_members(root, (*intent["files"], *intent["edits"]))
                _inspect(root, future, intent["files"])
                for path in _ordered_sources(intent["files"]):
                    _move_file(
                        root / path,
                        journal / "original" / path,
                        intent["files"][path],
                        namespace=namespace,
                    )
                _guard_git(root, plan)
                _inspect(root, future, intent["files"])
                _require_framework_git_boundary(root, root / "litai")
                if retention is not None:
                    # A5: member-wise into the retained, shared ``litai/``.
                    _place_members(
                        root, journal, intent, retention, reservation, namespace
                    )
                else:
                    with reservation.moving(future, root / "litai"):
                        _move_directory(
                            future,
                            root / "litai",
                            intent["future_node"],
                            namespace=namespace,
                        )
                for path, item in intent["edits"].items():
                    _move_file(
                        root / path,
                        journal / "original" / path,
                        item,
                        namespace=namespace,
                    )
                    _move_file(
                        journal / "edited" / path,
                        root / path,
                        item,
                        edited=True,
                        namespace=namespace,
                    )
                _inspect(root, root / "litai", intent["files"])
                _guard_application(root, plan, placed=True, before=census)
                _guard_git(root, plan)
                snapshot = ProjectConfigurationStore(root).read()
                if snapshot.manifest_path != root / "litai" / PROJECT_FILENAME:
                    _fail(
                        "recovery_conflict",
                        "contained authority did not become canonical",
                    )
                # While this owner still HOLDS its reservation, record the
                # native custody of its own lock coordinates under litai/, so
                # successors exempt them only by that proof (never by name).
                _write(
                    journal / LOCK_CUSTODY,
                    canonical_json_bytes(
                        _lock_custody(
                            root,
                            plan,
                            reservation.created_root,
                            reservation.descriptors,
                        )
                    )
                    + b"\n",
                )
                _write(journal / "completed", b"placement complete\n")
                _flush(journal)
        except (OSError, ValueError, RuntimeError) as exc:
            suffix = (
                exc.code.removeprefix("project.layout.")
                if isinstance(exc, ProjectLayoutPlanError)
                else "migration_interrupted"
            )
            raise ProjectLayoutPlanError(
                suffix,
                f"{exc} (retained journal; run project layout recover with {expected})",
            ) from exc
    return {**plan, "writes": True, "applied": True, "journal": str(journal)}


def recover_legacy_layout_migration(
    root: Path,
    expected: str,
    *,
    acknowledge: bool,
    successor_plan_identity: str | None = None,
    successor_journals: tuple = (),
) -> dict:
    """``successor_journals``: the update composer's LATER steps as
    ``(owner, bound plan identity)``; their retained residue inside the placed
    directory is admitted only by each owner's canonical decoder."""
    if not acknowledge:
        _fail("acknowledgement_required", "acknowledge rollback of the exact migration")
    root = Path(root).absolute()
    coordination = layout_coordination(root)
    with hold_migration_namespaces(
        root, git_marker=not coordination.project_scoped
    ) as namespace:
        bind_coordination_custody(namespace, coordination)
        return _recover_legacy_layout_migration(
            root,
            expected,
            successor_plan_identity,
            namespace,
            _validate_successor_journals(successor_journals),
        )


def _recover_legacy_layout_migration(
    root, expected, successor_plan_identity, namespace, journals=()
):
    layout_coordination(root)
    with ProjectConfigurationStore.layout_lock(root):
        coordination = layout_coordination(root)
        from literate_ai.adapters.project_layout_continuation import (
            journal_path,
            recover_catalog_continuation,
        )

        continuation = journal_path(root, expected)
        require_safe_directory(continuation.parent, allow_missing=True)
        if os.path.lexists(continuation):
            require_safe_directory(continuation)
            return recover_catalog_continuation(
                root,
                expected,
                **(
                    {"successor_plan_identity": successor_plan_identity}
                    if successor_plan_identity is not None
                    else {}
                ),
            )
        if successor_plan_identity is not None:
            _fail(
                "framework_scope_conflict",
                "successor identity requires a catalog journal",
            )
        # A3: on a protecting root THIS plan's journal is at its own
        # coordinate beside the retained singleton (unchanged elsewhere).
        coordination, _retention = protected_coordination(root, coordination, expected)
        journal, intent = _load_journal(coordination, expected)
        if intent["plan"]["project"] != str(root):
            _fail("recovery_conflict", "journal belongs to another worktree")
        _rollback(root, journal, intent, namespace, journals)
        archive = coordination.rolled_back(journal.stat().st_ino)
        _move_directory(
            journal, archive, list(directory_node(journal)), namespace=namespace
        )
    return {
        **intent["plan"],
        "writes": True,
        "rolled_back": True,
        "journal": str(archive),
    }


HISTORY = "litai/.literate/history"


def history_path(root: Path, expected: str) -> Path:
    """The archived coordinate of one completed metadata journal."""
    return (
        Path(root)
        / HISTORY
        / ("metadata-placement-" + canonical_identity({"layout_plan": expected}).digest)
    )


def _require_archival_context(
    root: Path, coordination, expected: str, envelope_identity: str | None = None
) -> None:
    """Typed admission for post-commit archival (no caller promise suffices).

    The caller must hold this root's live layout lease and a live lifecycle
    owner of the contained project, and the envelope beside this journal must
    be COMMITTED and name this exact metadata plan.
    """
    from literate_ai.adapters.lifecycle_lock import require_lifecycle_owner
    from literate_ai.adapters.project_layout_lease import (
        current_layout_lease,
        require_layout_lease,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        require_archived_committed_step,
        require_committed_step_anywhere,
    )

    try:
        require_layout_lease(current_layout_lease(root), root)
    except Exception as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "archival requires the live layout lease"
        ) from exc
    try:
        require_lifecycle_owner(root)
    except Exception as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "archival requires the live lifecycle owner"
        ) from exc
    if envelope_identity is None:
        # The live committed envelope, or (after a crash that followed the
        # envelope's own archival) the archived committed one naming this plan.
        require_committed_step_anywhere(coordination, root, "metadata", expected)
    else:
        require_archived_committed_step(root, envelope_identity, "metadata", expected)


def _history_directory(root: Path) -> Path:
    history = root / HISTORY
    require_safe_directory(root / "litai/.literate")
    try:
        os.mkdir(history, 0o700)
        _flush(history.parent)
    except FileExistsError:
        require_safe_directory(history)
    return history


def archive_completed_migration(root: Path, expected: str) -> dict:
    """Archive a COMPLETED metadata journal under ``litai/.literate/history/``.

    Admission is typed (``_require_archival_context``): live lease, live
    lifecycle owner and a committed envelope naming this plan. Idempotent
    across a crash: the journal is validated at whichever of its two
    coordinates it occupies and moved with this owner's exclusive mover.
    """
    root = Path(root).absolute()
    coordination = layout_coordination(root)
    _require_archival_context(root, coordination, expected)
    # A3: THIS plan's journal coordinate (unchanged on every other root).
    coordination, _retention = protected_coordination(root, coordination, expected)
    target = history_path(root, expected)
    live, archived = os.path.lexists(coordination.journal), os.path.lexists(target)
    if live == archived:
        _fail(
            "recovery_conflict",
            "a completed metadata journal must occupy exactly one coordinate",
        )
    journal, intent = _load_journal(coordination, expected, None if live else target)
    if intent["plan"]["project"] != str(root):
        _fail("recovery_conflict", "journal belongs to another worktree")
    if _file(journal / "completed")[1] != b"placement complete\n":
        _fail("recovery_conflict", "only a completed placement may be archived")
    if live:
        _history_directory(root)
        _move_directory(journal, target, list(directory_node(journal)))
    return {"journal": str(target), "coordination_scope": coordination.scope}


def archive_root_coordination(
    root: Path, expected: str, envelope_identity: str
) -> dict:
    """Move the emptied root coordinate, with validated histories, into history.

    The container is never deleted by pathname. Its retained rolled-back
    journals are validated as this owner's (``_require_rolled_back``), then the
    whole container is moved by its recorded native node with the exclusive
    mover, so a replacement directory refuses instead of being removed. After
    this nothing of the layout coordination remains at the application root.
    The envelope must already be archived by the composer.
    """
    root = Path(root).absolute()
    coordination = layout_coordination(root)
    if not coordination.project_scoped:
        return {"archived": None, "state": "not-project-scoped", "histories": []}
    _require_archival_context(root, coordination, expected, envelope_identity)
    _, intent = _load_journal(coordination, expected, history_path(root, expected))
    node = intent.get("container_node")
    target = root_coordination_history(root, expected)
    live, archived = os.path.lexists(coordination.container), os.path.lexists(target)
    if node is None or live == archived:
        _fail(
            "recovery_conflict",
            "the root layout coordinate must occupy exactly one coordinate",
        )
    if archived:
        # Crash after the move: validated at its deterministic history
        # coordinate by the native node recorded in the metadata journal.
        if list(directory_node(target)) != node:
            _fail("recovery_conflict", "the archived root coordinate was replaced")
        return {"archived": str(target), "state": "already-archived", "histories": []}
    if list(directory_node(coordination.container)) != node:
        _fail("recovery_conflict", "the root layout coordinate was replaced; preserved")
    histories = _require_owned_container(coordination)
    _history_directory(root)
    try:
        _move_directory(coordination.container, target, node)
    except ValueError as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the root layout coordinate was replaced; preserved"
        ) from exc
    return {
        "archived": str(target),
        "state": "archived",
        "histories": [f"{ROOT_COORDINATION}/{name}" for name in histories],
    }


def root_coordination_history(root: Path, expected: str) -> Path:
    """Deterministic history coordinate of one plan's root layout container."""
    return (
        Path(root)
        / HISTORY
        / ("root-coordination-" + canonical_identity({"layout_plan": expected}).digest)
    )


globals().update(_bind_native_identity_boundaries(globals(), ("_guard_git",)))
del _bind_native_identity_boundaries


def _compensated_successor_journals(
    coordination: LayoutCoordination, identity: str
) -> tuple:
    """(owner, identity) of every successor step of each retained COMPENSATED
    envelope (owner-decoded) whose metadata step is ``identity``."""
    from literate_ai.adapters.project_layout_update_envelope import (
        COMPENSATED_PREFIX,
        require_retired_compensated,
    )

    container = coordination.container
    if not os.path.lexists(container):
        return ()
    journals = []
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    for name in sorted(os.listdir(container)):
        if not name.startswith(COMPENSATED_PREFIX):
            continue
        if retained_excluded(container / name):
            continue  # A4 (§7.3): exactly a protecting U's Q row
        envelope = require_retired_compensated(coordination, coordination.root, name)
        steps = [(row["owner"], row["plan_identity"]) for row in envelope["steps"]]
        preserved = envelope.get("preserved_predecessors") or []
        if ("metadata", identity) in steps and preserved[:1] == ["metadata"]:
            # int8: a preserved completed catalog/framework prefix is never
            # a compensated successor (its journal stays completed).
            journals.extend(row for row in steps if row[0] not in preserved)
    return tuple(journals)


def completed_metadata_placement(root: Path) -> dict | None:
    """The ORIGINAL metadata owner's custody of an already-applied placement
    (design §4.2 "partially contained", §5.1 ``partial``): its completed
    journal at the project-scoped coordinate, decoded by the canonical
    ``_load_journal`` under the identity the journal itself binds, with the
    exact completion marker, and the LIVE contained manifest equal to the
    journal's own recorded after-image. ``None`` when no journal exists; any
    other shape is a typed ``recovery_conflict`` (never a guess)."""
    coordination = layout_coordination(root)
    if not os.path.lexists(coordination.journal):
        return None
    # A3 (protecting root): the singleton is U's retained Q, never a
    # placement; THIS owner's live journal is the one at the coordinate its
    # own decoded plan identity derives (none live: no placement custody).
    protected = protected_journals(root, coordination)
    retention = None
    if protected is not None:
        if not protected:
            return None
        if len(protected) != 1:
            _fail("recovery_conflict", "more than one live metadata journal")
        coordination = protected[0][0]
        from literate_ai.adapters.project_layout_historical_retention import (
            retention_for,
        )

        retention = retention_for(root)
    journal = coordination.journal
    if (
        not os.path.lexists(journal / "completed")
        or _file(journal / "completed")[1] != b"placement complete\n"
    ):
        _fail("recovery_pending", "the metadata journal is not a completed placement")
    try:
        identity = json.loads(_file(journal / "intent.json")[1])["plan"][
            "plan_identity"
        ]
    except (KeyError, TypeError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "completed metadata journal is unreadable"
        ) from exc
    if type(identity) is not str:
        _fail("recovery_conflict", "completed metadata journal identity is invalid")
    journal, intent = _load_journal(coordination, identity)
    # Exact recorded bytes and native nodes, not a re-parse: the intent as its
    # writer serialized it, the journal directory, the placed ``litai`` (the
    # renamed future) and every directory the placement created.
    if (
        _file(journal / "intent.json")[1]
        != canonical_json_bytes({**intent, "identity": canonical_identity(intent).uri})
        + b"\n"
    ):
        _fail("recovery_conflict", "completed metadata intent bytes changed")
    shared = intent.get("retained_shared")
    if (shared is None) != (retention is None) or (
        retention is not None
        and retention.binding() != intent["plan"].get("historical_protects")
    ):
        _fail("recovery_conflict", "the placement does not bind this protection")
    if list(directory_node(journal)) != intent["journal_node"] or (
        list(directory_node(root / "litai" if shared is None else journal / "future"))
        != intent["future_node"]
    ):
        _fail("recovery_conflict", "completed placement directory node changed")
    if shared is not None:
        # A5: the shared Q-ancestors are the anchored ones (never replaced),
        # and every recorded unit is at its target by its recorded node.
        _require_shared_unchanged(root, intent)
        record = _read_member_placement(journal, root, intent)
        if record is None:
            _fail("recovery_conflict", "the protected placement has no member record")
        for row in record["units"]:
            if _unit_node(root / row["path"]) != list(row["node"]):
                _fail("recovery_conflict", f"placed unit changed: {row['path']}")
    for target, node in intent["future_nodes"].items():
        if list(directory_node(root / target)) != node:
            _fail("recovery_conflict", f"created directory changed: {target}")
    # The owner's own post-placement guard over EVERY after-image it created
    # in ``litai/`` (exact file set, modes, identities, Git boundary). A
    # PARTIAL continuation that was COMPENSATED left its successors' own
    # rolled-back journals in the preserved ``litai/``: they are admitted
    # ONLY by the same canonical successor residue decoders the rollback
    # uses, for exactly the successor steps a retained compensated envelope
    # (decoded, ``require_retired_compensated``) bound beside THIS metadata
    # identity. Nothing else is admitted.
    journals = _compensated_successor_journals(coordination, identity)
    # int8 completed catalog/framework PREFIX: a later owner's COMPLETED
    # journal (decoded by that owner's ONE canonical decoder) replaced some of
    # this owner's after-images. Each replacement must CONTINUE this
    # placement exactly: the later owner's recorded original is this owner's
    # recorded after-image (node and bytes, so it now sits in that owner's
    # journal), and its published after-image is what the guard expects.
    successors = _completed_successor_prefix(root)
    replaced, overlay, admitted, moved = merge_successor_overlays(successors)

    def later_owner(path):
        return replaced.get(path) or moved.get(path)

    for path, row in intent["files"].items():
        later = later_owner("litai/" + path)
        if later is not None and (later["node"], later["from"]) != (
            row["placed_node"],
            row["to"],
        ):
            _fail("recovery_conflict", f"completed prefix does not continue: {path}")
    for path, row in intent.get("edits", {}).items():
        later = later_owner(path)
        if later is not None and (later["node"], later["from"]) != (
            row["edited_node"],
            row["to"],
        ):
            _fail("recovery_conflict", f"completed prefix does not continue: {path}")
    retired = frozenset(
        source.removeprefix("litai/")
        for source in moved
        if source.startswith("litai/")
        and source.removeprefix("litai/") in intent["files"]
    )
    for name in retired:
        if os.path.lexists(root / "litai" / name):
            _fail("recovery_conflict", f"a moved after-image reappeared: {name}")
    # Only this owner's RECORDED created parents (native node re-proved above
    # through ``future_nodes``) of a retired after-image may stay empty.
    parents = frozenset(
        ancestor.as_posix()
        for name in retired
        for ancestor in Path(name).parents
        if ancestor != Path(".")
        and f"litai/{ancestor.as_posix()}" in intent["future_nodes"]
    )
    from literate_ai.adapters.project_layout_historical_scope import protecting

    with protecting(retention) if retention is not None else nullcontext():
        _inspect(
            root,
            root / "litai",
            intent["files"],
            successors=bool(journals),
            journals=journals,
            overlay=overlay,
            admitted=frozenset(admitted),
            retired=retired,
            parents=parents,
        )
    # The retired originals ARE the rollback authority: every recorded
    # original (moved files and reviewed reference backups), every placed
    # after-image and every edited live document must be its RECORDED native
    # node with its recorded bytes and mode (canonical ``_file``), never a
    # same-byte replacement.
    records = []
    # An after-image a completed later owner replaced was proved above to be
    # that owner's recorded original (its decoder re-proved it in its journal).
    for path, row in intent["files"].items():
        records.append((journal / "original" / path, row["node"], row["from"], row))
        if later_owner("litai/" + path) is None:
            records.append((root / "litai" / path, row["placed_node"], row["to"], row))
    for path, row in intent.get("edits", {}).items():
        records.append((journal / "original" / path, row["node"], row["from"], row))
        if later_owner(path) is None:
            records.append((root / path, row["edited_node"], row["to"], row))
    for location, node, digest, row in records:
        if not os.path.lexists(location):
            _fail(
                "recovery_conflict",
                f"completed placement record missing: {location.name}",
            )
        live_node, content, mode = _file(location)
        if (live_node, _identity(content), mode) != (node, digest, row["mode"]):
            _fail(
                "recovery_conflict",
                f"completed placement record changed: {location.name}",
            )
    manifest = root / "litai" / PROJECT_FILENAME
    later = replaced.get("litai/" + PROJECT_FILENAME)
    expected_manifest = (
        intent["files"][PROJECT_FILENAME]["to"] if later is None else later["to"]
    )
    if _identity(_file(manifest)[1]) != expected_manifest:
        _fail(
            "recovery_conflict",
            "the contained manifest is not the completed placement's after-image",
        )
    value = {
        "plan_identity": identity,
        "journal_identity": canonical_identity(intent).uri,
        "moved": sorted(intent["files"]),
    }
    if successors:
        value["completed_successors"] = {
            owner: {
                "plan_identity": custody["plan_identity"],
                "journal_identity": custody["journal_identity"],
            }
            for owner, custody in sorted(successors.items())
        }
    return value


def merge_successor_overlays(successors: dict):
    """Merge the later owners' decoded COMPLETED custody in step order
    (catalog, then framework) into ``(replaced, overlay, admitted, moved)``.

    Provenance is chained by SOURCE coordinate as well as destination:

    - an in-place replacement of an earlier overlaid destination must continue
      it exactly (the later recorded original IS the earlier after-image);
    - a later MOVE whose SOURCE is an earlier owner's overlaid destination
      (earlier writes X, later moves X to Y) must likewise continue it, and
      RETIRES the intermediate entry: X leaves ``replaced`` and ``overlay``
      (nothing is expected at X any more) and the merged row keeps the
      earliest original (source, node, bytes) so the metadata owner's
      continuation check still sees its own after-image as the original.

    Anything else that overlaps refuses typed."""
    replaced, overlay, admitted, moved = {}, {}, set(), {}
    for custody in successors.values():
        admitted.update(custody["journal_names"])
        admitted.update(
            name.removeprefix("litai/") for name in custody.get("coordination", ())
        )
        for destination, row in custody["replaced"].items():
            source = row["source"]
            earlier = replaced.get(destination)
            if source != destination and source in replaced:
                if earlier is not None:
                    _fail(
                        "recovery_conflict",
                        f"completed prefixes overlap: {destination}",
                    )
                # earlier owner wrote ``source``; this owner moved it on.
                earlier = replaced.pop(source)
                overlay.pop(source.removeprefix("litai/"), None)
            if earlier is not None and moved.get(earlier["source"]) is earlier:
                # SAME lineage (the earlier owner moved its original here):
                # this validated continuation supersedes that ``moved`` entry;
                # it is re-keyed below by the earliest source. An unrelated
                # claim on the same source still refuses below.
                del moved[earlier["source"]]
            if earlier is not None:
                # Ordered continuation: the later owner's recorded original IS
                # the earlier owner's recorded after-image (node and bytes).
                if (row["node"], row["from"]) != (
                    earlier["after_node"],
                    earlier["to"],
                ):
                    _fail(
                        "recovery_conflict",
                        f"completed prefixes do not continue: {destination}",
                    )
                row = {
                    **row,
                    "source": earlier["source"],
                    "node": earlier["node"],
                    "from": earlier["from"],
                }
            replaced[destination] = row
            if row["source"] != destination:
                # The chain MOVED its original coordinate away (retired into
                # a journal, its after-image at destination).
                if row["source"] in moved:
                    _fail(
                        "recovery_conflict",
                        f"completed prefixes overlap: {row['source']}",
                    )
                moved[row["source"]] = row
            if destination.startswith("litai/"):
                overlay[destination.removeprefix("litai/")] = (row["mode"], row["to"])
    return replaced, overlay, admitted, moved


def _completed_successor_prefix(root: Path) -> dict:
    """``{owner: custody}`` of the later owners' COMPLETED journals (int8
    PARTIAL prefix), each from that owner's ONE canonical decoder; absent
    owners are omitted. A framework prefix without the catalog's is valid (the
    catalog step is a no-op for a project without imported catalogs)."""
    from literate_ai.adapters.project_layout_continuation import (
        completed_catalog_prefix,
    )
    from literate_ai.adapters.project_layout_framework_transaction import (
        completed_framework_prefix,
    )

    found = {}
    for owner, decoder in (
        ("catalog", completed_catalog_prefix),
        ("framework", completed_framework_prefix),
    ):
        custody = decoder(root)
        if custody is not None:
            found[owner] = custody
    return found


# int21 (B(2)): the metadata owner's recorded-future answer for a successor
# residue decoder. The scope names ONLY (root, plan identity) and is set only
# by ``_rollback`` around its own residue inspection; it grants nothing by
# itself: the answer is re-derived from THIS owner's canonical coordination
# journal for ``root`` (``layout_coordination`` + ``_load_journal`` under that
# plan identity), its project binding, no live ``litai`` and the recorded
# ``future_node`` of the canonical ``future``.
import contextvars as _contextvars  # noqa: E402

_FUTURE_SCOPE = _contextvars.ContextVar("litai_metadata_future_scope", default=None)


def recorded_future_literate(root):
    scope = _FUTURE_SCOPE.get()
    if scope is None or scope[0] != str(root):
        return None
    root = Path(root)
    retention = None
    try:
        coordination = layout_coordination(root)
    except ProjectLayoutPlanError:
        return None
    try:
        journal, intent = _load_journal(coordination, scope[1])
    except ProjectLayoutPlanError:
        # A3 (§7.3): on a protecting root the singleton is U's retained Q and
        # THIS plan's journal is at its own derived coordinate; every other
        # root answers exactly as before (None).
        try:
            live, retention = protected_coordination(root, coordination, scope[1])
            if retention is None:
                return None
            journal, intent = _load_journal(live, scope[1])
        except ProjectLayoutPlanError:
            return None
    future = journal / "future"
    if (
        intent["plan"]["project"] != str(root)
        or (
            # A5: the protected ``litai`` is the SHARED retained directory
            # and stays live; ``future`` holds V's member-wise inverse.
            "retained_shared" not in intent
            if retention is not None
            else os.path.lexists(root / "litai")
        )
        or not os.path.lexists(future)
        or list(directory_node(future)) != intent["future_node"]
    ):
        return None
    return future.absolute() / ".literate"


def _bind_recorded_future_reader():
    """int22 (B(2), Codex HOLD): seal, at TRUSTED MODULE INITIALIZATION, the
    ORIGINAL recorded-future reader's finite read closure (no baseline is
    taken at first use). Starting from ``recorded_future_literate``, every
    reachable ``literate_ai`` function (through its globals, its closure
    cells, function-level imports and the attributes its names reach on the
    modules it references, to a fixpoint; this includes ``_load_journal``,
    ``layout_coordination`` and ``directory_node``) is recorded with its
    function state: code, defaults and keyword defaults (object AND repr),
    closure tuple and cell contents, and globals and builtins mappings. Every
    name each one reads is recorded with its resolution (module global, or
    builtin with NO shadowing global). So is every attribute those names
    reach on a referenced module and on that module's loaded submodules,
    standard-library modules included, which pins ``os.path.lexists``. The
    checker uses only callables captured here. It first re-proves the full
    state of each helper it calls by direct attribute reads, and it refuses
    with an inline typed raise, never through a callable failure function.
    Explicit boundary: functions outside ``literate_ai`` (standard library, C
    builtins) and class internals (``Path`` methods, ``ContextVar.get``) are
    pinned by identity where read, not walked. A module-level container
    mutated in place keeps its identity and is not fingerprinted here."""
    import sys as trusted_sys
    import types as trusted_types

    namespace = globals()
    empty = object()
    trusted_repr, trusted_tuple, trusted_value_error = repr, tuple, ValueError

    def cells_of(function):
        held = []
        for cell in function.__closure__ or ():
            try:
                held.append(cell.cell_contents)
            except trusted_value_error:
                held.append(empty)
        return trusted_tuple(held)

    def state_of(function):
        return (
            function.__code__,
            function.__defaults__,
            function.__kwdefaults__,
            trusted_repr(function.__defaults__),
            trusted_repr(function.__kwdefaults__),
            function.__closure__,
            cells_of(function),
            function.__globals__,
            function.__builtins__,
        )

    def names_of(code):
        found, pending = set(), [code]
        while pending:
            item = pending.pop()
            found.update(item.co_names)
            pending.extend(
                const
                for const in item.co_consts
                if isinstance(const, trusted_types.CodeType)
            )
        return found

    def ours(value):
        return isinstance(value, trusted_types.FunctionType) and (
            value.__module__ or ""
        ).startswith("literate_ai")

    functions, modules, all_names = {}, {}, set()
    pending = [recorded_future_literate]
    while True:
        before = (len(functions), len(modules), len(all_names))
        while pending:
            function = pending.pop()
            if id(function) in functions:
                continue
            names = names_of(function.__code__)
            all_names.update(names)
            resolved = []
            for name in sorted(names):
                if name in function.__globals__:
                    value = function.__globals__[name]
                    resolved.append((name, True, value))
                elif name in function.__builtins__:
                    value = function.__builtins__[name]
                    resolved.append((name, False, value))
                else:
                    module = trusted_sys.modules.get(name)
                    if module is not None:
                        modules[id(module)] = module
                    continue
                if isinstance(value, trusted_types.ModuleType):
                    modules[id(value)] = value
                elif ours(value):
                    pending.append(value)
            for value in cells_of(function):
                if ours(value):
                    pending.append(value)
            functions[id(function)] = (function, state_of(function), tuple(resolved))
        for module in list(modules.values()):
            for name in sorted(all_names):
                child = trusted_sys.modules.get(module.__name__ + "." + name)
                if child is not None and id(child) not in modules:
                    modules[id(child)] = child
        for module in list(modules.values()):
            for name in sorted(all_names):
                value = vars(module).get(name)
                if ours(value) and id(value) not in functions:
                    pending.append(value)
        if not pending and before == (len(functions), len(modules), len(all_names)):
            break
    graph = tuple(functions.values())
    attributes = tuple(
        (module.__dict__, name, module.__dict__[name])
        for module in modules.values()
        for name in sorted(all_names)
        if name in module.__dict__
    )
    error_type = ProjectLayoutPlanError
    length = len
    reason = (
        "source_namespace_closure",
        "original metadata recorded-future reader changed",
    )

    def helper_pin(function):
        cells = function.__closure__ or ()
        return (
            function,
            function.__code__,
            function.__defaults__,
            function.__kwdefaults__,
            function.__closure__,
            trusted_tuple(cell.cell_contents for cell in cells),
        )

    helpers = (helper_pin(state_of), helper_pin(cells_of))

    def check():
        for function, code, defaults, keywords, closure, contents in helpers:
            if (
                function.__code__ is not code
                or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords
                or function.__closure__ is not closure
            ):
                raise error_type(*reason)
            index = 0
            for cell in closure or ():
                try:
                    held = cell.cell_contents
                except trusted_value_error:
                    raise error_type(*reason) from None
                if held is not contents[index]:
                    raise error_type(*reason)
                index += 1
        if namespace.get("_recorded_future_bindings") is not check:
            raise error_type(*reason)
        for function, state, resolved in graph:
            live = state_of(function)
            if (
                live[0] is not state[0]
                or live[1] is not state[1]
                or live[2] is not state[2]
                or live[3] != state[3]
                or live[4] != state[4]
                or live[5] is not state[5]
                or live[7] is not state[7]
                or live[8] is not state[8]
                or length(live[6]) != length(state[6])
            ):
                raise error_type(*reason)
            index = 0
            for value in live[6]:
                if value is not state[6][index]:
                    raise error_type(*reason)
                index += 1
            scope, builtin_scope = state[7], state[8]
            for name, is_global, value in resolved:
                if is_global:
                    if name not in scope or scope[name] is not value:
                        raise error_type(*reason)
                elif name in scope or builtin_scope.get(name) is not value:
                    raise error_type(*reason)
        for scope, name, value in attributes:
            if scope.get(name) is not value:
                raise error_type(*reason)

    return check


_recorded_future_bindings = _bind_recorded_future_reader()

from literate_ai.adapters import component_namespace_closing as _closing  # noqa: E402

_closing.register_recorded_future_owner(
    recorded_future_literate, _recorded_future_bindings
)
# int23 (PC v2): the reservation proof's ORIGINAL bounded reader.
_closing.register_reservation_read_port(_file)

"""Successor-attempt journal coordinates on a compensated PARTIAL resume.

Design §4.2/§5.1 (integration-7). A PARTIAL continuation that was compensated
leaves each successor owner's rolled-back journal at its identity-named
coordinate inside the preserved ``litai/``. Resuming the same completed
placement plans the same successor identities, so the new attempt's journal
coordinate would be occupied by the previous attempt's evidence.

The previous attempt's journal is NEVER moved, renamed or deleted (its
namespace and native nodes stay exactly what the earlier compensation census
recorded). Instead each owner's journal coordinates for one plan identity
form a CHAIN:

    <canonical>                       the first attempt
    <canonical>-after-<inode of N>    the attempt after rolled-back member N

A successor coordinate is used ONLY when the chain's last member is admitted
as this operation's own compensated predecessor:

* the owner's ONE canonical decoder proves it is its exact rolled-back journal
  for ``identity`` (recorded journal node, intent, marker, closed membership)
  — a changed journal refuses there;
* a retained COMPENSATED envelope (``require_retired_compensated``) that
  PRESERVED the live completed metadata placement binds ``(owner,
  identity)`` as a successor step — a rolled-back journal no such envelope
  issued (foreign) refuses here.

The chain link is the predecessor's RECORDED native inode (the decoder binds
the live directory node to it), so the active coordinate is a pure function
of the owner-issued nodes: a crash before the new journal exists leaves
nothing to undo, and compensation of the new attempt leaves only its own new
coordinate. A sibling with the chain prefix that is not a chain member is
never admitted (the caller refuses with it still in place).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from literate_ai.adapters.project_layout_filesystem import (
    charge_access,
    charged_lexists,
    charged_listdir,
)

INFIX = "-after-"
_SUFFIX = re.compile(r"[1-9][0-9]{0,19}")


def successor_name(canonical: str, inode: int) -> str:
    if type(inode) is not int or inode <= 0:
        raise ValueError("chain link must be a native inode")
    return f"{canonical}{INFIX}{inode}"


def is_chain_name(name: str, canonical: str) -> bool:
    """``canonical`` or a syntactically valid successor coordinate."""
    if name == canonical:
        return True
    prefix = canonical + INFIX
    return name.startswith(prefix) and bool(_SUFFIX.fullmatch(name[len(prefix) :]))


MAX_ATTEMPTS = 64  # bounded owner policy: attempts per plan identity


def _refuse(message: str):
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

    raise ProjectLayoutPlanError("recovery_conflict", f"attempt chain: {message}")


def _directory_node(path: Path) -> tuple[int, int]:
    """The REAL directory's native node, never following a link: the named
    entry must be a directory by ``lstat`` and the no-follow directory
    descriptor must be that same node; anything else (symlink, junction,
    regular file, swapped entry) is a typed foreign-node refusal BEFORE any
    link or marker under it is followed."""
    import stat

    from literate_ai._filesystem import stat_is_link_or_reparse

    charge_access(path)
    named = path.lstat()
    # The shared link/reparse policy (Windows junctions and every reparse
    # point included), never the lstat mode alone.
    if not stat.S_ISDIR(named.st_mode) or stat_is_link_or_reparse(named):
        _refuse(f"{path.name} is not a real directory (foreign node; preserved)")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    if os.name == "nt":
        return (named.st_dev, named.st_ino)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        _refuse(f"{path.name} cannot be opened as a no-follow directory (preserved)")
    try:
        opened = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
        _refuse(f"{path.name} changed while its node was read (preserved)")
    return (named.st_dev, named.st_ino)


def chain(parent: Path, canonical: str) -> list[Path]:
    """The EXISTING chain members in order (first attempt first). A member
    without a ``rolled-back`` marker ends the chain (it is the active one).

    Bounded and no-follow: every member must be a REAL directory (no-follow
    node check) before its marker or successor is examined; a repeated
    native node or path (cycle) or more than ``MAX_ATTEMPTS`` members is a
    typed refusal. Foreign entries are never touched."""
    parent = Path(parent)
    members: list[Path] = []
    seen_nodes: set[tuple[int, int]] = set()
    path = parent / canonical
    while charged_lexists(path):
        if len(members) >= MAX_ATTEMPTS:
            _refuse("more attempts than the owner policy bounds (preserved)")
        node = _directory_node(path)
        if node in seen_nodes or path in members:
            _refuse(f"{path.name} repeats a chain node (cycle; preserved)")
        seen_nodes.add(node)
        members.append(path)
        if not charged_lexists(path / "rolled-back"):
            break
        path = parent / successor_name(canonical, node[1])
    return members


def active(parent: Path, canonical: str) -> Path:
    """The coordinate of the latest attempt (``canonical`` when none)."""
    members = chain(parent, canonical)
    return members[-1] if members else Path(parent) / canonical


def unchained(parent: Path, canonical: str) -> list[Path]:
    """Siblings carrying the chain prefix that are NOT chain members."""
    parent = Path(parent)
    if not charged_lexists(parent):
        return []
    members = {path.name for path in chain(parent, canonical)}
    prefix = canonical + INFIX
    return [
        parent / name
        for name in sorted(charged_listdir(parent))
        if name.startswith(prefix) and name not in members
    ]


def require_link(journal: Path, canonical: str, recorded_inode: int, fail) -> None:
    """A decoded member at ``journal`` is ON the chain: its name is canonical
    or the successor of the previous member's live node, and its own recorded
    node is the live directory (checked by the caller's decoder)."""
    journal = Path(journal)
    if journal.name == canonical:
        return
    members = chain(journal.parent, canonical)
    if journal not in members:
        fail("journal is not on its owner's attempt chain")
    if type(recorded_inode) is not int or recorded_inode != journal.lstat().st_ino:
        fail("journal is not its recorded native node")


def require_compensated_successor(root: Path, owner: str, identity: str, fail):
    """``(owner, identity)`` is a successor step of a retained COMPENSATED
    envelope that preserved the LIVE completed metadata placement."""
    import json

    from literate_ai.adapters.project_layout_migration import (
        _compensated_successor_journals,
        _file,
        _load_journal,
        layout_coordination,
        protected_journals,
    )

    # The completed metadata journal's OWN identity through its canonical
    # decoder and exact completion marker. The full completed-placement guard
    # (``completed_metadata_placement``) is the applied link's currentness,
    # re-proved at each successor's ingress BEFORE any write; it is not
    # re-run here, mid-apply, over the live successors' own changes.
    coordination = layout_coordination(Path(root))
    # §7.3 A3 (protecting root ONLY): the singleton is U's retained Q, never
    # a metadata placement. The preserved placement is the ONE live fresh
    # metadata journal at the coordinate its decoded plan identity derives
    # (``protected_journals``) that carries the completion marker; none or
    # several refuse below as pending. None elsewhere: the singleton, as
    # before.
    live = protected_journals(Path(root), coordination)
    if live is not None:
        completed = [
            found
            for found, _identity in live
            if os.path.lexists(found.journal / "completed")
        ]
        if len(completed) != 1:
            fail(
                f"{owner} journal is pending (no single completed protected "
                "metadata placement)"
            )
        coordination = completed[0]
    journal = coordination.journal
    if (
        not os.path.lexists(journal / "completed")
        or _file(journal / "completed")[1] != b"placement complete\n"
    ):
        fail(f"{owner} journal is pending (no completed metadata placement)")
    # The METADATA placement's identity selects the retained compensated
    # envelopes; it must not shadow ``identity`` (the successor OWNER's own
    # plan identity), which is what those envelopes bind as ``(owner,
    # identity)`` for each successor step.
    try:
        metadata_identity = json.loads(_file(journal / "intent.json")[1])["plan"][
            "plan_identity"
        ]
    except (KeyError, TypeError, ValueError):
        fail(f"{owner}: the completed metadata journal is unreadable")
    if type(metadata_identity) is not str:
        fail(f"{owner}: the completed metadata journal identity is invalid")
    _load_journal(coordination, metadata_identity)
    custody = {"plan_identity": metadata_identity}
    journals = _compensated_successor_journals(coordination, metadata_identity)
    if (owner, identity) not in journals:
        fail(
            f"{owner} rolled-back journal is not this operation's compensated "
            "predecessor"
        )
    return custody


def next_attempt(
    root: Path, owner: str, identity: str, journal: Path, node, fail
) -> Path:
    """The successor coordinate after the owner-DECODED rolled-back
    ``journal`` (``node``: its RECORDED native node), admitted only as this
    operation's own compensated predecessor. Nothing is written here."""
    require_compensated_successor(root, owner, identity, fail)
    journal = Path(journal)
    if (
        type(node) is not list
        or len(node) != 3
        or any(type(value) is not int for value in node)
        or journal.lstat().st_ino != node[1]
        or not os.path.lexists(journal / "rolled-back")
    ):
        fail(f"{owner} rolled-back journal is not its recorded node")
    canonical = journal.name.split(INFIX, 1)[0]
    if chain(journal.parent, canonical)[-1] != journal:
        fail(f"{owner} rolled-back journal is not the chain's last attempt")
    target = journal.parent / successor_name(canonical, node[1])
    if os.path.lexists(target):
        fail(f"{owner} successor attempt coordinate is occupied")
    return target


__all__ = [
    "INFIX",
    "active",
    "chain",
    "is_chain_name",
    "next_attempt",
    "require_compensated_successor",
    "require_link",
    "successor_name",
    "unchained",
]

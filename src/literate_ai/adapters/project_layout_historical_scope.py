"""§7.3 historical compatibility: the recording-only scope of A1 (rev5 §1.6).

The candidate owners recover the authentic historical journals in their own
internal order. Their ONLY historical-format write is the terminal
``rolled-back`` marker (F7, C6, the renewal markers, M5). While the scoped
historical recovery runs, that write is replaced by the candidate's own
witnessed completion record in its anchored progress journal (rev5 §1.6,
rev6 §2.2): a recording change, never an effect-order change.

This module is deliberately tiny and dependency-free so every owner can
consult it at its marker point without importing the recovery driver.
"""

from __future__ import annotations

from contextvars import ContextVar
from pathlib import Path

_SCOPE: ContextVar = ContextVar("litai_historical_a1_scope", default=None)


def scoped_terminal(owner: str, journal) -> bool:
    """True when the scoped historical recovery recorded ``owner``'s terminal
    state for ``journal`` in its OWN progress journal (no historical marker is
    then written); False outside the scope (the owner writes its marker)."""
    scope = _SCOPE.get()
    if scope is None:
        return False
    scope(owner, Path(journal))
    return True


def enter(recorder):
    return _SCOPE.set(recorder)


def leave(token) -> None:
    _SCOPE.reset(token)


def active() -> bool:
    return _SCOPE.get() is not None


# ---------------------------------------------------------------------------
# A4 (rev3; rev10 §3.6): the PROTECTING retention scope of the discovery scans
# ---------------------------------------------------------------------------
#
# While a fresh update V (or its detection) runs on a root a completed
# historical recovery U protects, the owners' name-prefix discovery scans
# (framework/catalog completed prefixes, the output/config journal admission,
# the composer's owner-journal and renewal scans, the coordination-container
# scans) must not take U's retained set Q for their own journals. The scope
# holds the verified ``Retention``; a scan asks ``retained_excluded(path)``,
# which is True ONLY for an exact Q row or an anchored candidate object of U
# verified against its anchor (``project_layout_historical_retention.
# excluded``). A partial match or a same-name replacement is NOT excluded:
# the scan sees it and refuses as it always did. Outside the scope (every
# non-protecting root) this is a constant False: no scan changes.

_RETENTION: ContextVar = ContextVar("litai_historical_retention", default=None)


def protecting(retention):
    """Context manager: discovery scans exclude ``retention``'s exact Q."""
    from contextlib import contextmanager

    @contextmanager
    def scope():
        token = _RETENTION.set(retention)
        try:
            yield retention
        finally:
            _RETENTION.reset(token)

    return scope()


def protecting_retention():
    return _RETENTION.get()


def retained_excluded(path) -> bool:
    """A4 for one discovered member at the absolute ``path``."""
    retention = _RETENTION.get()
    if retention is None:
        return False
    from literate_ai.adapters.project_layout_historical_retention import excluded

    path = Path(path)
    for tree, base in (("root", retention.root), ("git-admin", retention.git_admin)):
        try:
            relative = path.relative_to(base)
        except ValueError:
            continue
        if relative.parts and not (tree == "root" and relative.parts[0] == ".git"):
            return excluded(retention, tree, relative.as_posix())
    return False


# ---------------------------------------------------------------------------
# rev4 §4 (child-set rule) during V's apply: the names V's COMPLETED steps
# placed in protected directories, each decoded from that step's OWN
# witnessed journal records at the moment of the check (never observed)
# ---------------------------------------------------------------------------

_V_NAMES: ContextVar = ContextVar("litai_historical_v_names", default=None)


def v_applying(names):
    """Context manager: ``names()`` returns ``{directory: [names]}`` decoded
    from the witnessed records of V's steps that completed so far."""
    from contextlib import contextmanager

    @contextmanager
    def scope():
        token = _V_NAMES.set(names)
        try:
            yield
        finally:
            _V_NAMES.reset(token)

    return scope()


def v_witnessed_names() -> dict:
    """The admitted V names of the active scope; ``{}`` outside it."""
    names = _V_NAMES.get()
    return {} if names is None else dict(names())

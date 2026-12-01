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

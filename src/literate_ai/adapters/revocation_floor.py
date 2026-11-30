"""D53: observed-floor rollback detection for the release revocations store.

Revocations are immutable, append-only versions ``revocations-1..N`` of one
store (``current_revocations``). Within one operation ``live_revocation_state``
already holds every observed version. Across operations nothing did, so deleting
the newest version made a valid shorter chain. Two floors close that for every
verifier that has seen, directly or through signed evidence, a newer version:

* **Authenticated published floor.** A trust policy that sets the versioned
  ``revocation_floor`` requires every matrix it authenticates to carry a
  ``RevocationFloor`` (store, version, SHA-256) inside the SIGNED predicate. The
  floor is read only from the verifier-issued result
  (``is_issued_current_evidence``): from the authenticated matrix envelope bytes,
  never from the unsigned current map, a plan or any other JSON label.
* **Local monotonic floor.** Per issuer/store, the newest version and digest
  this host has accepted, kept under the operator state directory. It only
  advances, and only after the whole verification succeeded.

A store whose history no longer holds the floor's exact version and bytes is
refused (``evidence.revocations.rolled-back``).

**Residual, stated.** A fresh verifier with no local floor, verifying evidence
signed before the newest revocations version, cannot detect that version's
deletion: no in-store mechanism can, because the store owner can delete any
asset. This is rollback detection against OBSERVED floors, not universal
deletion detection. Existing validity and retention limits are unchanged.

A policy without ``revocation_floor`` keeps its earlier behaviour exactly: no
floor is read or written. Absence of a floor in EVIDENCE is never taken to mean
the evidence is old: under a floor policy it is refused.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from literate_ai.security.evidence.records import (
    RevocationFloor,
)

LOCAL_FLOORS_SCHEMA = "literate-ai/revocation-floors@1"
_MAX_LOCAL_BYTES = 1024 * 1024


class RevocationFloorError(ValueError):
    """A refusal with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


def require_floor_profile(policy) -> None:
    """A NEW release-evidence profile must require the signed revocation floor.

    Published for the profile owners (``provision_release_evidence``); an
    already committed policy is pinned by identity and keeps its behaviour.
    """

    from literate_ai.security.evidence.records import REVOCATION_FLOOR_VERSION

    if getattr(policy, "revocation_floor", None) != REVOCATION_FLOOR_VERSION:
        raise RevocationFloorError(
            "evidence.revocations.floor-required",
            "a new release-evidence profile must require the signed revocation floor",
        )


def revocation_store_key(repository: str, release: str) -> str:
    """The issuer/store identity a floor is bound to."""

    return f"github:{repository}#{release}"


def observe_revocation_floor(store, key: str) -> RevocationFloor:
    """The floor a producer signs: the store's newest version and its digest."""

    from .github_release_evidence_store import current_revocations

    _, version, chain = current_revocations(store)
    return RevocationFloor(key, version, chain[version])


def authenticated_revocation_floor(prepared) -> RevocationFloor | None:
    """The floor inside the AUTHENTICATED matrix of a verifier-issued result.

    Only the exact object ``prepare_current_evidence``/``verify_current_evidence``
    returned is accepted; the matrix is decoded from the envelope bytes that the
    graph verified against the trust policy, never from the map or the plan.
    """

    from literate_ai.application.current_evidence import is_issued_current_evidence
    from literate_ai.security.evidence.dsse import DsseEnvelope
    from literate_ai.security.evidence.records import EvidenceMatrix
    from literate_ai.security.evidence.statements import EvidenceStatement

    if not is_issued_current_evidence(prepared):
        raise RevocationFloorError(
            "evidence.revocations.floor-unauthenticated",
            "the floor must come from a verifier-issued result",
        )
    root = prepared.current.matrix
    verified = {
        item.reference.identity: item.content
        for item in prepared.verification.graph.objects
    }
    envelope = verified.get(root.identity)
    if envelope is None:
        raise RevocationFloorError(
            "evidence.revocations.floor-unauthenticated", "matrix was not verified"
        )
    statement = EvidenceStatement.from_bytes(DsseEnvelope.from_bytes(envelope).payload)
    if not isinstance(statement.predicate, EvidenceMatrix):
        raise RevocationFloorError("evidence.revocations.floor-unauthenticated")
    return statement.predicate.revocation_floor


def require_floor_in_chain(floor: RevocationFloor, chain: Mapping[int, str]) -> None:
    """The observed chain still holds exactly the floor's version and bytes."""

    newest = max(chain) if chain else 0
    if floor.version > newest:
        raise RevocationFloorError(
            "evidence.revocations.rolled-back",
            f"{floor.store} newest {newest} is below floor {floor.version}",
        )
    if chain[floor.version] != floor.sha256:
        raise RevocationFloorError(
            "evidence.revocations.rolled-back",
            f"{floor.store} version {floor.version} bytes differ from the floor",
        )


@dataclass(frozen=True, slots=True)
class FloorAdvance:
    """What one ``advance`` did: the floor now held, and whether it moved."""

    floor: RevocationFloor
    advanced: bool


def _fsync_directory(directory: Path) -> None:
    # ``write_release_file`` fsyncs the file before its atomic replace; the
    # replace itself is durable only once the directory entry is synced.
    if os.name == "nt":
        return
    descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _invalid(path: Path, detail: str = "") -> RevocationFloorError:
    return RevocationFloorError(
        "evidence.revocations.local-floor-invalid", f"{path}: {detail}".rstrip(": ")
    )


@dataclass(frozen=True, slots=True)
class LocalRevocationFloors:
    """Per issuer/store monotonic floors this host has accepted.

    Every advance is one serialized reread -> compare -> merge -> write under the
    repository's cross-process lock (``exclusive_cache_lock``) on a sibling lock
    file, so concurrent verifiers can neither lower a floor nor drop another
    store's floor. Writes go through the release atomic writer (temporary file,
    file fsync, atomic replace) followed by a directory fsync.
    """

    path: Path

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(f".{self.path.name}.lock")

    def _read(self) -> dict[str, dict[str, object]]:
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise _invalid(self.path, type(exc).__name__) from exc
        if len(data) > _MAX_LOCAL_BYTES:
            raise _invalid(self.path, "too large")
        try:
            value = json.loads(data)
        except ValueError as exc:  # includes UnicodeDecodeError
            raise _invalid(self.path, "not JSON") from exc
        # Every shape is checked explicitly: a damaged floor never resets to
        # "no floor" and never escapes as an untyped error.
        if (
            not isinstance(value, dict)
            or set(value) != {"schema", "floors"}
            or value["schema"] != LOCAL_FLOORS_SCHEMA
            or not isinstance(value["floors"], dict)
        ):
            raise _invalid(self.path, "shape")
        floors: dict[str, dict[str, object]] = {}
        for key, item in value["floors"].items():
            if not isinstance(item, dict) or set(item) != {"version", "sha256"}:
                raise _invalid(self.path, "floor shape")
            try:
                RevocationFloor(key, item["version"], item["sha256"])
            except (ValueError, TypeError) as exc:
                raise _invalid(self.path, "floor value") from exc
            floors[key] = {"version": item["version"], "sha256": item["sha256"]}
        return floors

    def floor(self, key: str) -> RevocationFloor | None:
        item = self._read().get(key)
        return None if item is None else RevocationFloor(key, **item)

    def require(self, key: str, chain: Mapping[int, str]) -> None:
        held = self.floor(key)
        if held is not None:
            require_floor_in_chain(held, chain)

    def _write(self, floors: Mapping[str, Mapping[str, object]]) -> None:
        from .release_atomic_writes import write_release_file

        payload = json.dumps(
            {"schema": LOCAL_FLOORS_SCHEMA, "floors": dict(floors)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        write_release_file(self.path, payload)
        _fsync_directory(self.path.parent)

    def advance(
        self, key: str, chain: Mapping[int, str], *, admit: bool = False
    ) -> FloorAdvance:
        """Raise ``key``'s floor to the chain's newest version; never lower it.

        A floor already held above this chain is kept and reported as not
        advanced; a held version whose bytes differ in this chain refuses. With
        ``admit`` (acceptance), the held floor must also be contained in this
        chain, decided under the same lock: a floor that moved past the chain
        since ``require`` refuses instead of reporting "not advanced".
        """

        from literate_ai._cache_lock import exclusive_cache_lock

        if not chain:
            raise RevocationFloorError(
                "evidence.revocations.rolled-back", "empty chain"
            )
        newest = max(chain)
        candidate = RevocationFloor(key, newest, chain[newest])
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with exclusive_cache_lock(self.lock_path):
            floors = self._read()
            held = floors.get(key)
            if held is not None:
                held_floor = RevocationFloor(key, **held)
                if held_floor.version >= candidate.version:
                    if admit or chain.get(held_floor.version, held_floor.sha256) != (
                        held_floor.sha256
                    ):
                        require_floor_in_chain(held_floor, chain)
                    return FloorAdvance(held_floor, False)
                require_floor_in_chain(held_floor, chain)
            floors[key] = {"version": candidate.version, "sha256": candidate.sha256}
            self._write(floors)
        return FloorAdvance(candidate, True)


def default_local_floors() -> LocalRevocationFloors:
    """The operator state directory's floors (``LITAI_STATE_DIR`` honoured)."""

    from .user_paths import resolve_user_paths

    return LocalRevocationFloors(
        Path(resolve_user_paths().state_root)
        / "release-evidence"
        / "revocation-floors.json"
    )


@dataclass(frozen=True, slots=True)
class PendingFloorAdvance:
    """Accept-time work: advance the local floor after the final recheck.

    ``commit`` is the acceptance decision: it refuses unless the floor held at
    commit time (under the lock) is exactly contained in the accepted chain.
    """

    local: LocalRevocationFloors
    key: str

    def commit(self, chain: Mapping[int, str]) -> FloorAdvance:
        return self.local.advance(self.key, chain, admit=True)


def enforce_revocation_floor(
    policy,
    prepared,
    chain: Mapping[int, str],
    *,
    store_key: str,
    local: LocalRevocationFloors | None = None,
) -> PendingFloorAdvance | None:
    """Check both floors for one verification; ``None`` for a pre-D53 policy.

    Call after the evidence verified and before the final unchanged-revocations
    recheck; then ``commit`` the returned advance with the re-read chain.
    """

    if getattr(policy, "revocation_floor", None) is None:
        return None  # earlier behaviour, exactly: nothing read or written
    floor = authenticated_revocation_floor(prepared)
    if floor is None:
        raise RevocationFloorError(
            "evidence.revocations.floor-missing",
            "this trust policy requires a signed revocation floor",
        )
    if floor.store != store_key:
        raise RevocationFloorError(
            "evidence.revocations.floor-unbound",
            f"signed floor names {floor.store}, not {store_key}",
        )
    require_floor_in_chain(floor, chain)
    local = default_local_floors() if local is None else local
    local.require(store_key, chain)
    return PendingFloorAdvance(local, store_key)


__all__ = [
    "LOCAL_FLOORS_SCHEMA",
    "FloorAdvance",
    "LocalRevocationFloors",
    "PendingFloorAdvance",
    "RevocationFloorError",
    "authenticated_revocation_floor",
    "default_local_floors",
    "enforce_revocation_floor",
    "observe_revocation_floor",
    "require_floor_in_chain",
    "require_floor_profile",
    "revocation_store_key",
]

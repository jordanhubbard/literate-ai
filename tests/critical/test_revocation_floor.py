"""D53 controls: observed-floor rollback detection for the revocations store.

Bounded and local: a temporary state root, the shared fixture signing key and
an in-memory signed graph. No real key, trust policy, store or activation.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.revocation_floor import (
    FloorAdvance,
    LocalRevocationFloors,
    RevocationFloorError,
    authenticated_revocation_floor,
    enforce_revocation_floor,
    revocation_store_key,
)
from literate_ai.security.evidence.current import CurrentEvidenceMap
from literate_ai.security.evidence.records import (
    REVOCATION_FLOOR_VERSION,
    EvidenceMatrix,
    RevocationFloor,
)
from literate_ai.security.evidence.trust import EvidenceTrustPolicy

REPOSITORY = Path(__file__).resolve().parents[2]
STORE = revocation_store_key("owner/repo", "evidence-revocations")
OTHER = revocation_store_key("owner/other", "evidence-revocations")


def _digest(version: int, tag: str = "") -> str:
    return hashlib.sha256(f"revocations-{version}{tag}".encode()).hexdigest()


def _chain(newest: int, **changed: str) -> dict[int, str]:
    return {
        version: changed.get(f"v{version}", _digest(version))
        for version in range(1, newest + 1)
    }


class LocalFloorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-d53-"))
        self.addCleanup(__import__("shutil").rmtree, self.root, True)
        self.path = self.root / "state" / "release-evidence" / "revocation-floors.json"

    def refused(self, code: str, call) -> None:
        with self.assertRaises(RevocationFloorError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_rollback_below_the_local_floor_is_refused(self) -> None:
        floors = LocalRevocationFloors(self.path)
        floors.advance(STORE, _chain(3))
        self.refused(
            "evidence.revocations.rolled-back", lambda: floors.require(STORE, _chain(2))
        )
        self.refused(
            "evidence.revocations.rolled-back",
            lambda: floors.require(STORE, _chain(3, v3=_digest(3, "replaced"))),
        )
        floors.require(STORE, _chain(4))  # appending is fine
        # Per issuer/store: another store has no floor yet.
        floors.require(OTHER, _chain(1))

    def test_the_floor_is_monotonic_across_restarts(self) -> None:
        LocalRevocationFloors(self.path).advance(STORE, _chain(3))
        restarted = LocalRevocationFloors(self.path)
        self.assertEqual(restarted.floor(STORE), RevocationFloor(STORE, 3, _digest(3)))
        # A lower observation never lowers it: typed "not advanced".
        self.assertEqual(
            restarted.advance(STORE, _chain(2)),
            FloorAdvance(RevocationFloor(STORE, 3, _digest(3)), False),
        )
        self.assertEqual(
            restarted.advance(STORE, _chain(3)),
            FloorAdvance(RevocationFloor(STORE, 3, _digest(3)), False),
        )
        self.assertEqual(restarted.advance(STORE, _chain(5)).floor.version, 5)
        # A fresh interpreter (a real restart) reads the same floor and refuses.
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(REPOSITORY / 'src')!r})\n"
            "from pathlib import Path\n"
            "from literate_ai.adapters.revocation_floor import (\n"
            "    LocalRevocationFloors, RevocationFloorError)\n"
            f"floors = LocalRevocationFloors(Path({str(self.path)!r}))\n"
            "chain = {v: __import__('hashlib').sha256(f'revocations-{v}'.encode())"
            ".hexdigest() for v in range(1, 5)}\n"
            "try:\n"
            f"    floors.require({STORE!r}, chain)\n"
            "except RevocationFloorError as exc:\n"
            "    print(exc.code); sys.exit(3)\n"
            "sys.exit(0)\n"
        )
        restart = subprocess.run(
            (sys.executable, "-I", "-c", code),
            capture_output=True,
            text=True,
            env={},
            check=False,
        )
        self.assertEqual(
            (restart.returncode, restart.stdout.strip()),
            (3, "evidence.revocations.rolled-back"),
            restart.stderr,
        )

    def test_invalid_state_shapes_are_typed_refusals(self) -> None:
        schema = "literate-ai/revocation-floors@1"
        good = {"version": 1, "sha256": _digest(1)}
        for name, raw in (
            ("array", "[]"),
            ("string", '"floors"'),
            ("number", "7"),
            ("not-json", "{"),
            ("not-utf8", b"\xff\xfe"),
            ("no-floors", json.dumps({"schema": schema})),
            ("floors-array", json.dumps({"schema": schema, "floors": []})),
            ("item-array", json.dumps({"schema": schema, "floors": {STORE: []}})),
            (
                "item-extra",
                json.dumps({"schema": schema, "floors": {STORE: {**good, "x": 1}}}),
            ),
            (
                "bad-version",
                json.dumps(
                    {"schema": schema, "floors": {STORE: {**good, "version": "1"}}}
                ),
            ),
            ("bad-key", json.dumps({"schema": schema, "floors": {"nope": good}})),
            ("other-schema", json.dumps({"schema": "x", "floors": {}})),
        ):
            with self.subTest(name):
                self.path.parent.mkdir(parents=True, exist_ok=True)
                data = raw if isinstance(raw, bytes) else raw.encode()
                self.path.write_bytes(data)
                floors = LocalRevocationFloors(self.path)
                for call in (
                    lambda floors=floors: floors.require(STORE, _chain(1)),
                    lambda floors=floors: floors.advance(STORE, _chain(2)),
                ):
                    self.refused("evidence.revocations.local-floor-invalid", call)
                # A damaged floor is never silently reset.
                self.assertEqual(self.path.read_bytes(), data)

    def _race(self, first, second) -> dict:
        """``second`` reads, then pauses until ``first`` finished or 1 s passed;
        without serialization ``first`` slips in between read and write."""

        import threading

        floors = LocalRevocationFloors(self.path)
        original = LocalRevocationFloors._read
        paused = threading.Event()
        done = threading.Event()
        results: dict[str, object] = {}

        def read(instance):
            value = original(instance)
            if threading.current_thread().name == "second" and not paused.is_set():
                paused.set()
                done.wait(1.0)
            return value

        def run(name, key, chain):
            try:
                results[name] = floors.advance(key, chain)
            except Exception as exc:  # noqa: BLE001 - reported by the test
                results[name] = exc
            if name == "first":
                done.set()

        with patch.object(LocalRevocationFloors, "_read", read):
            late = threading.Thread(target=run, name="second", args=("second", *second))
            late.start()
            self.assertTrue(paused.wait(5.0))
            early = threading.Thread(target=run, name="first", args=("first", *first))
            early.start()
            early.join(10)
            late.join(10)
        return results

    def test_concurrent_advances_never_lower_the_floor(self) -> None:
        """Codex's lost update: a lower verifier that read before a higher one
        committed must not replace it."""

        results = self._race((STORE, _chain(2)), (STORE, _chain(1)))
        persisted = LocalRevocationFloors(self.path).floor(STORE)
        self.assertEqual(persisted, RevocationFloor(STORE, 2, _digest(2)), results)
        self.assertTrue(
            all(isinstance(v, FloorAdvance) for v in results.values()), results
        )
        floors = LocalRevocationFloors(self.path)
        self.assertEqual(floors.floor(STORE), RevocationFloor(STORE, 2, _digest(2)))
        # Lower after higher, now: typed "not advanced", the higher one kept.
        self.assertEqual(
            floors.advance(STORE, _chain(1)),
            FloorAdvance(RevocationFloor(STORE, 2, _digest(2)), False),
        )

    def test_concurrent_writers_keep_every_store(self) -> None:
        results = self._race((OTHER, _chain(2)), (STORE, _chain(3)))
        persisted = LocalRevocationFloors(self.path)
        self.assertEqual(
            (persisted.floor(STORE), persisted.floor(OTHER)),
            (
                RevocationFloor(STORE, 3, _digest(3)),
                RevocationFloor(OTHER, 2, _digest(2)),
            ),
            results,
        )
        self.assertTrue(all(v.advanced for v in results.values()), results)
        floors = LocalRevocationFloors(self.path)
        self.assertEqual(floors.floor(STORE), RevocationFloor(STORE, 3, _digest(3)))
        self.assertEqual(floors.floor(OTHER), RevocationFloor(OTHER, 2, _digest(2)))

    def test_a_floor_that_moved_since_require_refuses_the_commit(self) -> None:
        """Codex's admission race: require(chain1), a concurrent advance to
        chain2, then commit(chain1) must refuse, never accept the old chain."""

        from literate_ai.adapters.revocation_floor import PendingFloorAdvance

        floors = LocalRevocationFloors(self.path)
        floors.advance(STORE, _chain(1))
        floors.require(STORE, _chain(1))
        pending = PendingFloorAdvance(floors, STORE)
        LocalRevocationFloors(self.path).advance(STORE, _chain(2))  # concurrent
        self.refused(
            "evidence.revocations.rolled-back", lambda: pending.commit(_chain(1))
        )
        self.assertEqual(floors.floor(STORE), RevocationFloor(STORE, 2, _digest(2)))
        # The helper alone still reports a lower observation as "not advanced".
        self.assertFalse(floors.advance(STORE, _chain(1)).advanced)
        self.assertEqual(pending.commit(_chain(3)).floor.version, 3)

    def test_writes_are_crash_safe(self) -> None:
        from literate_ai.adapters import revocation_floor

        floors = LocalRevocationFloors(self.path)
        floors.advance(STORE, _chain(2))
        before = self.path.read_bytes()
        # A crash at the replace leaves the previous floor intact and complete.
        with (
            patch("os.replace", side_effect=OSError("crash at replace")),
            self.assertRaises(OSError),
        ):
            floors.advance(STORE, _chain(3))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(floors.floor(STORE).version, 2)
        self.assertEqual(
            sorted(
                p.name
                for p in self.path.parent.iterdir()
                if not p.name.endswith(".lock")
            ),
            [self.path.name],
        )
        # The committed replace is followed by a directory fsync.
        synced = []
        real = revocation_floor._fsync_directory
        with patch.object(
            revocation_floor,
            "_fsync_directory",
            lambda directory: (synced.append(directory), real(directory)),
        ):
            floors.advance(STORE, _chain(3))
        self.assertEqual(synced, [self.path.parent])
        self.assertEqual(floors.floor(STORE).version, 3)


class ProfileTests(unittest.TestCase):
    """New profiles require the floor; old profiles are byte-for-byte unchanged."""

    def policy(self, **changes) -> EvidenceTrustPolicy:
        from tests.support.fixtures_test_evidence_graph import _Graph

        return dataclasses.replace(_Graph().policy, **changes)

    def test_a_new_profile_without_a_floor_is_refused(self) -> None:
        """The published new-profile check (wired by the profile owner into
        ``provision_release_evidence``) refuses a policy without the floor."""

        from literate_ai.adapters.revocation_floor import require_floor_profile

        with self.assertRaises(RevocationFloorError) as refused:
            require_floor_profile(self.policy())
        self.assertEqual(refused.exception.code, "evidence.revocations.floor-required")
        require_floor_profile(self.policy(revocation_floor=REVOCATION_FLOOR_VERSION))
        # The floor is versioned: only the supported version is accepted.
        for value in (2, True, "1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                EvidenceTrustPolicy.from_dict(
                    {**self.policy().to_dict(), "revocation_floor": value}
                )

    def test_an_old_profile_keeps_its_bytes_identity_and_behaviour(self) -> None:
        old = self.policy()
        expected = {
            "schema",
            "signers",
            "minimum_signatures",
            "maximum_run_age_seconds",
            "maximum_run_duration_seconds",
            "maximum_clock_skew_seconds",
            "maximum_revocation_age_seconds",
            "minimum_retention_seconds",
        }
        self.assertEqual(set(old.to_dict()), expected)
        self.assertEqual(EvidenceTrustPolicy.from_dict(old.to_dict()), old)
        new = self.policy(revocation_floor=REVOCATION_FLOOR_VERSION)
        self.assertNotEqual(new.identity, old.identity)  # pinned: not a downgrade
        state = Path(tempfile.mkdtemp(prefix="litai-d53-old-"))
        self.addCleanup(__import__("shutil").rmtree, state, True)
        local = LocalRevocationFloors(state / "floors.json")
        # No floor is read or written, whatever the chain, as before D53.
        self.assertIsNone(
            enforce_revocation_floor(
                old, object(), _chain(1), store_key=STORE, local=local
            )
        )
        self.assertFalse((state / "floors.json").exists())


class AuthenticatedFloorTests(unittest.TestCase):
    """The floor is read only from the signed matrix of a verifier-issued result."""

    @classmethod
    def setUpClass(cls) -> None:
        from literate_ai.adapters.project_validation import (
            validated_project_authority_identity,
        )
        from tests.support.fixtures_test_project_test_receipt_cli import (
            configure_receipt_policy,
            finalize_candidate,
            invoke,
            make_candidate,
        )

        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name).resolve() / "project"
        status, result = invoke("init", str(cls.root), "--flavor", "python")
        if status:
            raise AssertionError(result)
        configure_receipt_policy(cls.root)
        cls.finalized = finalize_candidate(make_candidate(cls.root))
        cls.authority = validated_project_authority_identity(
            cls.root, synchronize_source_intelligence=False
        )

    def setUp(self) -> None:
        self.state = Path(tempfile.mkdtemp(prefix="litai-d53-auth-"))
        self.addCleanup(__import__("shutil").rmtree, self.state, True)
        self.local = LocalRevocationFloors(self.state / "floors.json")

    def prepared(self, floor: RevocationFloor | None, *, floor_policy: bool = False):
        from literate_ai.application.current_evidence import prepare_current_evidence
        from literate_ai.contracts import canonical_json_bytes
        from literate_ai.projects import load_project
        from literate_ai.security.evidence.plan import EvidenceVerificationPlan
        from tests.support.fixtures_test_evidence_graph import _Graph
        from tests.support.fixtures_test_evidence_retention import _claims

        graph = _Graph()
        ref = graph.blob(
            canonical_json_bytes(self.finalized) + b"\n", "application/json"
        )
        graph.resign(
            "matrix",
            dataclasses.replace(
                graph.records["matrix"], subject=ref, revocation_floor=floor
            ),
        )
        requirement = graph.requirements["matrix"]
        graph.requirements["matrix"] = dataclasses.replace(
            requirement,
            expectation=dataclasses.replace(requirement.expectation, subject=ref),
            artifacts=(("subject", ref),),
        )
        plan = EvidenceVerificationPlan(
            self.authority,
            graph.refs["matrix"],
            tuple(
                sorted(graph.requirements.values(), key=lambda r: r.envelope.identity)
            ),
        )
        self.policy = dataclasses.replace(
            graph.policy, revocation_floor=REVOCATION_FLOOR_VERSION
        )
        return prepare_current_evidence(
            load_project(self.root),
            plan=plan,
            policy=self.policy if floor_policy else graph.policy,
            resolver=graph.resolver,
            retention=_claims(graph),
            current_state=graph.state,
            project_authority=lambda: self.authority,
        )

    def enforce(self, prepared, chain, *, store=STORE):
        return enforce_revocation_floor(
            self.policy, prepared, chain, store_key=store, local=self.local
        )

    def refused(self, code: str, call) -> None:
        with self.assertRaises(RevocationFloorError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)

    def test_rollback_below_the_signed_floor_is_refused(self) -> None:
        prepared = self.prepared(RevocationFloor(STORE, 3, _digest(3)))
        self.assertEqual(
            authenticated_revocation_floor(prepared),
            RevocationFloor(STORE, 3, _digest(3)),
        )
        # Version 3 deleted after the signer observed it: the shorter chain refuses.
        self.refused(
            "evidence.revocations.rolled-back",
            lambda: self.enforce(prepared, _chain(2)),
        )
        # Version 3 replaced by other bytes: refused too.
        self.refused(
            "evidence.revocations.rolled-back",
            lambda: self.enforce(prepared, _chain(3, v3=_digest(3, "replaced"))),
        )
        self.assertFalse(self.local.path.exists())
        # The intact chain, or one with more versions, is accepted and the
        # local floor advances only on commit.
        advance = self.enforce(prepared, _chain(4))
        self.assertFalse(self.local.path.exists())
        self.assertEqual(advance.commit(_chain(4)).floor.version, 4)

    def test_an_unauthenticated_or_unbound_floor_is_refused(self) -> None:
        prepared = self.prepared(RevocationFloor(STORE, 1, _digest(1)))
        # A copy is not the verifier-issued result: its matrix is not trusted.
        self.refused(
            "evidence.revocations.floor-unauthenticated",
            lambda: self.enforce(dataclasses.replace(prepared), _chain(1)),
        )
        # The unsigned map cannot carry a floor at all.
        with self.assertRaises(ValueError):
            CurrentEvidenceMap.from_dict(
                {
                    **prepared.current.to_dict(),
                    "revocation_floor": {
                        "store": STORE,
                        "version": 1,
                        "sha256": _digest(1),
                    },
                }
            )
        # A signed floor for another issuer/store does not bind this store.
        self.refused(
            "evidence.revocations.floor-unbound",
            lambda: self.enforce(prepared, _chain(1), store=OTHER),
        )

    def test_generic_verification_requires_the_signed_floor(self) -> None:
        """Every front door: the generic verifier itself refuses a floor
        policy's matrix without a signed floor, and accepts a signed one."""

        from literate_ai.security.evidence.checks import EvidenceTrustError

        with self.assertRaisesRegex(
            EvidenceTrustError, "evidence.trust.revocation-floor-missing"
        ):
            self.prepared(None, floor_policy=True)
        floor = RevocationFloor(STORE, 1, _digest(1))
        verified = self.prepared(floor, floor_policy=True)
        self.assertEqual(verified.current.trust_policy, self.policy.identity)
        self.assertEqual(authenticated_revocation_floor(verified), floor)
        # The old policy still authenticates the unfloored matrix unchanged.
        self.assertIsNone(authenticated_revocation_floor(self.prepared(None)))

    def test_a_floor_policy_refuses_a_matrix_without_a_signed_floor(self) -> None:
        prepared = self.prepared(None)
        self.refused(
            "evidence.revocations.floor-missing",
            lambda: self.enforce(prepared, _chain(5)),
        )
        # The unsigned-floor matrix bytes are exactly the earlier format.
        matrix = authenticated_revocation_floor(prepared)
        self.assertIsNone(matrix)
        self.assertNotIn(
            "revocation_floor", EvidenceMatrix.to_dict(_Graph_matrix(prepared))
        )

    def test_older_evidence_is_caught_by_the_local_floor(self) -> None:
        """Deletion after this host saw a newer version is detected even for
        evidence signed earlier; a fresh host is the documented residual."""

        newer = self.prepared(RevocationFloor(STORE, 2, _digest(2)))
        self.enforce(newer, _chain(2)).commit(_chain(2))
        older = self.prepared(RevocationFloor(STORE, 1, _digest(1)))
        self.refused(
            "evidence.revocations.rolled-back", lambda: self.enforce(older, _chain(1))
        )
        # Residual (stated, not a detection claim): a fresh verifier with no
        # local floor and only evidence signed at version 1 cannot see that a
        # version 2 existed and was deleted.
        fresh = LocalRevocationFloors(self.state / "fresh.json")
        self.assertIsNotNone(
            enforce_revocation_floor(
                self.policy, older, _chain(1), store_key=STORE, local=fresh
            )
        )


def _Graph_matrix(prepared) -> EvidenceMatrix:  # noqa: N802 - test helper
    from literate_ai.security.evidence.dsse import DsseEnvelope
    from literate_ai.security.evidence.statements import EvidenceStatement

    objects = {
        item.reference.identity: item.content
        for item in prepared.verification.graph.objects
    }
    envelope = objects[prepared.current.matrix.identity]
    return EvidenceStatement.from_bytes(
        DsseEnvelope.from_bytes(envelope).payload
    ).predicate


if __name__ == "__main__":
    unittest.main()

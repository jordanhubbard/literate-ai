"""Closed purpose-bound development key document and the unchanged raw-key owners.

Fixture seeds only. The document separates key files against direct reuse under
the trusted same-operator model; ``created_by`` is a declaration, not proof of
disjoint origin, and a hand-wrapped existing seed is outside that model.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from literate_ai.adapters.development_evidence_key import (
    DEVELOPMENT_EVIDENCE_KEY_COMMAND,
    MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES,
    DevelopmentEvidenceKeyError,
    development_evidence_key_document,
    parse_development_evidence_key,
)
from literate_ai.contracts.identity import canonical_json_bytes
from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError
from literate_ai.security.evidence import Ed25519EvidenceSigner
from literate_ai.security.evidence.dsse import DsseError

_SEED = bytes(range(32))


def _document(**changes) -> dict:
    value = json.loads(development_evidence_key_document(_SEED))
    value.update(changes)
    return value


class DevelopmentEvidenceKeyDocumentTests(unittest.TestCase):
    def assertRefused(self, raw, code="development_evidence.key_document_invalid"):
        with self.assertRaises(DevelopmentEvidenceKeyError) as raised:
            parse_development_evidence_key(raw)
        self.assertEqual(raised.exception.code, code)
        self.assertNotIn(_SEED.hex(), str(raised.exception))

    def test_canonical_document_round_trips_to_the_same_signer(self):
        raw = development_evidence_key_document(_SEED)
        key = parse_development_evidence_key(raw)
        self.assertEqual(key.public_key, Ed25519EvidenceSigner(_SEED).public_key)
        self.assertEqual(key.signer().public_key, key.public_key)
        self.assertLessEqual(len(raw), MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES)
        self.assertNotIn(_SEED.hex(), repr(key))

    def test_exact_schema_is_enforced(self):
        refused = {
            "raw seed": (_SEED, "development_evidence.key_raw_seed_refused"),
            "empty": (b"", None),
            "oversized": (b" " * (MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES + 1), None),
            "not json": (b"{" * 40, None),
            "unknown field": (canonical_json_bytes(_document(extra="x")), None),
            "wrong schema": (canonical_json_bytes(_document(schema="other@1")), None),
            "wrong purpose": (
                canonical_json_bytes(_document(purpose="telemetry")),
                "development_evidence.key_purpose_mismatch",
            ),
            "wrong command": (
                canonical_json_bytes(
                    _document(created_by={"command": "import", "version": "1"})
                ),
                None,
            ),
            "extra provenance": (
                canonical_json_bytes(
                    _document(
                        created_by={
                            "command": DEVELOPMENT_EVIDENCE_KEY_COMMAND,
                            "version": "1",
                            "host": "x",
                        }
                    )
                ),
                None,
            ),
            "upper-case hex": (
                canonical_json_bytes(
                    _document(private_key=_document()["private_key"].upper())
                ),
                None,
            ),
            "short hex": (canonical_json_bytes(_document(public_key="ab")), None),
            "numeric field": (canonical_json_bytes(_document(public_key=1)), None),
            "mismatched public key": (
                canonical_json_bytes(
                    _document(
                        public_key=Ed25519EvidenceSigner(
                            bytes(range(1, 33))
                        ).public_key.hex()
                    )
                ),
                "development_evidence.key_public_mismatch",
            ),
            "not canonical": (
                json.dumps(_document(), indent=1).encode(),
                "development_evidence.key_document_not_canonical",
            ),
        }
        for name, (raw, code) in refused.items():
            with self.subTest(name=name):
                self.assertRefused(
                    raw, code or "development_evidence.key_document_invalid"
                )
        duplicate = development_evidence_key_document(_SEED).replace(
            b'{"created_by"', b'{"purpose":"x","created_by"', 1
        )
        self.assertRefused(duplicate)

    def test_formatting_requires_a_32_byte_private_key(self):
        for value in (b"", b"x" * 31, b"x" * 33, "seed"):
            with self.assertRaises(DevelopmentEvidenceKeyError):
                development_evidence_key_document(value)

    def test_held_key_is_not_copyable_or_restorable(self):
        import copy
        import pickle

        key = parse_development_evidence_key(development_evidence_key_document(_SEED))
        for operation in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(DevelopmentEvidenceKeyError):
                operation(key)


class UnchangedRawKeyOwnerTests(unittest.TestCase):
    """The real raw-key owners refuse the whole document and still take seeds.

    Exercised call paths: ``Ed25519EvidenceSigner(private_key)`` (the signer
    owner used by worker telemetry and evidence signing), and the worker
    telemetry configuration's key read, which pins the key file through a
    one-file ``PinnedInputClosure`` bounded to 32 bytes and then requires
    exactly 32 bytes (``adapters/worker_telemetry_configuration.py``). No
    in-repository release-key loader exists; release trust policies hold public
    keys only, and their exclusion is the held release-isolation capture.
    """

    def test_signer_owner_refuses_the_document_and_accepts_raw_seeds(self):
        document = development_evidence_key_document(_SEED)
        with self.assertRaises(DsseError):
            Ed25519EvidenceSigner(document)
        self.assertEqual(len(Ed25519EvidenceSigner(_SEED).public_key), 32)

    def test_telemetry_key_read_refuses_the_document_and_accepts_raw_seeds(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            document_path = directory / "document.key"
            document_path.write_bytes(development_evidence_key_document(_SEED))
            seed_path = directory / "seed.key"
            seed_path.write_bytes(_SEED)

            def telemetry_key_read(path):
                part = PinnedInputClosure(
                    maximum_files=1, maximum_file_bytes=32, maximum_total_bytes=32
                )
                key = part.pin(path, boundary=path.parent, label="private-key")
                if len(key) != 32:
                    raise ValueError("private_key_invalid")
                return key

            with self.assertRaises(PinnedInputClosureError):
                telemetry_key_read(document_path)
            self.assertEqual(telemetry_key_read(seed_path), _SEED)

    def test_telemetry_reader_source_still_uses_that_exact_key_read(self):
        from literate_ai.adapters import worker_telemetry_configuration

        source = Path(worker_telemetry_configuration.__file__).read_text()
        self.assertIn('key = read(key_path, "private-key", 32, private=True)', source)
        self.assertIn('_refuse("private_key_invalid")', source)


if __name__ == "__main__":
    unittest.main()


class CreateDevelopmentEvidenceKeyTests(unittest.TestCase):
    """k2 creation owner, exercised only under temporary private directories."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "development-evidence"
        self.directory.mkdir(mode=0o700)
        self.destination = self.directory / "ed25519.key"

    def test_creates_one_private_purpose_document_and_returns_only_the_public_key(self):
        from literate_ai.adapters.development_evidence_key import (
            create_development_evidence_key,
        )

        public_key = create_development_evidence_key(self.destination)
        raw = self.destination.read_bytes()
        key = parse_development_evidence_key(raw)
        self.assertEqual(key.public_key, public_key)
        self.assertEqual(len(public_key), 32)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.destination.stat().st_nlink, 1)
        self.assertEqual(
            sorted(path.name for path in self.directory.iterdir()), ["ed25519.key"]
        )
        other = self.directory / "other.key"
        self.assertNotEqual(create_development_evidence_key(other), public_key)

    def test_existing_winner_is_never_overwritten_and_nothing_else_is_created(self):
        from literate_ai.adapters import development_evidence_key as owner

        self.destination.write_bytes(b"winner")
        with self.assertRaises(DevelopmentEvidenceKeyError) as raised:
            owner.create_development_evidence_key(self.destination)
        self.assertEqual(
            raised.exception.code, "development_evidence.key_destination_exists"
        )
        self.assertEqual(self.destination.read_bytes(), b"winner")
        # A winner appearing between the check and the link also survives.
        real_link = os.link

        def racing_link(source, target, **kwargs):
            Path(target).write_bytes(b"racer")
            return real_link(source, target, **kwargs)

        racer = self.directory / "raced.key"
        with unittest.mock.patch.object(owner.os, "link", racing_link):
            with self.assertRaises(DevelopmentEvidenceKeyError):
                owner.create_development_evidence_key(racer)
        self.assertEqual(racer.read_bytes(), b"racer")
        self.assertEqual(
            sorted(path.name for path in self.directory.iterdir()),
            ["ed25519.key", "raced.key"],
        )

    def test_unsafe_destinations_and_failures_leave_no_files(self):
        from literate_ai.adapters import development_evidence_key as owner

        self.directory.chmod(0o750)
        with self.assertRaises(DevelopmentEvidenceKeyError):
            owner.create_development_evidence_key(self.destination)
        self.directory.chmod(0o700)
        for destination in (Path("relative.key"), self.directory / ".." / "x.key"):
            with self.assertRaises(DevelopmentEvidenceKeyError):
                owner.create_development_evidence_key(destination)
        with unittest.mock.patch.object(owner.os, "fsync", side_effect=OSError("io")):
            with self.assertRaises(DevelopmentEvidenceKeyError):
                owner.create_development_evidence_key(self.destination)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_no_production_code_calls_the_creation_owner(self):
        import ast

        from literate_ai.adapters import development_evidence_key as owner

        root = Path(owner.__file__).resolve().parents[1]
        callers = []
        for path in root.rglob("*.py"):
            if path.name == "development_evidence_key.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                name = (
                    node.id
                    if isinstance(node, ast.Name)
                    else node.attr
                    if isinstance(node, ast.Attribute)
                    else node.name
                    if isinstance(node, ast.alias)
                    else None
                )
                if name == "create_development_evidence_key":
                    callers.append(path)
        self.assertEqual(callers, [])

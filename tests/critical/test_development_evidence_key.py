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
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_identity, canonical_json_bytes
from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError
from literate_ai.security.evidence import Ed25519EvidenceSigner
from literate_ai.security.evidence.dsse import DsseError

_SEED = bytes(range(32))
_WORKFLOW = canonical_identity({"fixture": "workflow"})
_TARGET = canonical_identity({"fixture": "target"})
_SCOPE = {
    "repository": "literate-ai-local-dev:fixture",
    "workflow": _WORKFLOW,
    "target": _TARGET,
    "store_id": "literate-ai-local-dev",
}
_TELEMETRY_SCHEMA = "literate-ai/private-worker-telemetry-configuration@1"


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
        self.assertEqual(key.signer(**_SCOPE).public_key, key.public_key)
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

    def test_actual_telemetry_configuration_loader_accepts_seed_refuses_document(
        self,
    ):
        """The unchanged ``load_worker_telemetry_configuration`` (controller role)."""
        import time as clock
        from datetime import UTC, datetime, timedelta

        from literate_ai.adapters.action_dispatch_wire import ActionDispatchDeadline
        from literate_ai.adapters.worker_telemetry_configuration import (
            load_worker_telemetry_configuration,
        )
        from literate_ai.adapters.worker_telemetry_wire_v2 import (
            WorkerTelemetryWireError,
        )
        from literate_ai.contracts import (
            ExecutionRequirements,
            ExecutionWorker,
            ExecutionWorkerCatalog,
            ExecutionWorkerKind,
            canonical_identity,
        )
        from literate_ai.contracts.worker_telemetry_authorization import (
            WorkerTelemetryScope,
        )
        from tests.support.host_platform import host_os_family

        controller_seed = bytes(range(10, 42))
        controller = Ed25519EvidenceSigner(controller_seed)
        worker_key = Ed25519EvidenceSigner(bytes(range(20, 52)))
        with tempfile.TemporaryDirectory() as temporary:
            private = Path(temporary) / "private"
            private.mkdir(mode=0o700)

            def put_private(path, content):
                path.write_bytes(content)
                path.chmod(0o600)

            worker = ExecutionWorker(
                "fixture",
                ExecutionWorkerKind.LOCAL,
                requirements=ExecutionRequirements(os_family=host_os_family()),
            )
            catalog = ExecutionWorkerCatalog((worker,))
            now = int(clock.time() * 1000)
            scope = WorkerTelemetryScope(
                worker.worker_id,
                worker.identity,
                canonical_identity("registration fixture"),
                catalog.identity,
                controller.public_key.hex(),
                worker_key.public_key.hex(),
                (canonical_identity("operation fixture"),),
                False,
                now - 1000,
                now + 120000,
                30000,
                20000,
                False,
                1000,
                1,
            )
            catalog_path = private / "catalog.json"
            scope_path = private / "scope.json"
            key_path = private / "controller.key"
            configuration = private / "controller.json"
            put_private(catalog_path, canonical_json_bytes(catalog.to_dict()))
            put_private(scope_path, canonical_json_bytes(scope.to_dict()))
            put_private(
                configuration,
                canonical_json_bytes(
                    {
                        "schema": _TELEMETRY_SCHEMA,
                        "role": "controller",
                        "worker_id": worker.worker_id,
                        "catalog": str(catalog_path),
                        "scope": str(scope_path),
                        "private_key": str(key_path),
                        "receiver_command": ["fixture-receiver"],
                        "observation_root": None,
                        "observation_namespace_identity": None,
                    }
                ),
            )

            def load():
                return load_worker_telemetry_configuration(
                    configuration,
                    role="controller",
                    deadline=ActionDispatchDeadline(
                        datetime.now(UTC) + timedelta(seconds=30)
                    ),
                )

            put_private(key_path, controller_seed)
            loaded = load()
            self.assertEqual(loaded.signer.public_key, controller.public_key)
            # The complete purpose document for the same key is refused.
            put_private(key_path, development_evidence_key_document(controller_seed))
            with self.assertRaises(WorkerTelemetryWireError) as raised:
                load()
            self.assertNotIn(controller_seed.hex(), str(raised.exception))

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
        from literate_ai.adapters import development_evidence_key as owner

        self.owner = owner
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.directory = self.base / "development-evidence"
        self.directory.mkdir(mode=0o700)
        self.destination = self.directory / "ed25519.key"

    def names(self, directory=None):
        return sorted(path.name for path in (directory or self.directory).iterdir())

    def assertCode(self, code, destination=None):
        with self.assertRaises(DevelopmentEvidenceKeyError) as raised:
            self.owner.create_development_evidence_key(destination or self.destination)
        self.assertEqual(raised.exception.code, "development_evidence." + code)
        return raised.exception

    def fsync_failing(self, *failing_calls):
        """Fail the listed fsync calls (1-based): 1 file, 2 directory, 3 cleanup."""
        calls = []
        real = os.fsync

        def fsync(descriptor):
            calls.append(descriptor)
            if len(calls) in failing_calls:
                raise OSError(5, "injected EIO")
            return real(descriptor)

        return unittest.mock.patch.object(self.owner.os, "fsync", fsync)

    def test_creates_one_private_document_and_returns_only_the_public_key(self):
        public_key = self.owner.create_development_evidence_key(self.destination)
        key = parse_development_evidence_key(self.destination.read_bytes())
        self.assertEqual(key.public_key, public_key)
        self.assertEqual(len(public_key), 32)
        metadata = self.destination.stat()
        self.assertEqual(metadata.st_mode & 0o777, 0o600)
        self.assertEqual(metadata.st_nlink, 1)
        self.assertEqual(self.names(), ["ed25519.key"])
        other = self.directory / "other.key"
        self.assertNotEqual(
            self.owner.create_development_evidence_key(other), public_key
        )

    def test_existing_winner_is_never_overwritten(self):
        self.destination.write_bytes(b"winner")
        self.assertCode("key_destination_exists")
        self.assertEqual(self.destination.read_bytes(), b"winner")
        self.assertEqual(self.names(), ["ed25519.key"])

    def test_winner_appearing_before_the_link_survives(self):
        real = os.link

        def racing(source, target, **kwargs):
            (self.directory / target).write_bytes(b"racer")
            return real(source, target, **kwargs)

        with unittest.mock.patch.object(self.owner.os, "link", racing):
            self.assertCode("key_destination_exists")
        self.assertEqual(self.destination.read_bytes(), b"racer")
        self.assertEqual(self.names(), ["ed25519.key"])

    def test_failure_before_the_link_leaves_no_file(self):
        with self.fsync_failing(1):
            self.assertCode("key_create_failed")
        self.assertEqual(self.names(), [])
        with unittest.mock.patch.object(
            self.owner.os, "link", side_effect=OSError(5, "injected EIO")
        ):
            self.assertCode("key_create_failed")
        self.assertEqual(self.names(), [])

    def test_interrupt_during_private_file_fsync_retires_the_temporary_entry(self):
        real = os.fsync
        calls = []

        def fsync(descriptor):
            calls.append(descriptor)
            if len(calls) == 1:
                raise KeyboardInterrupt()
            return real(descriptor)

        with unittest.mock.patch.object(self.owner.os, "fsync", fsync):
            with self.assertRaises(KeyboardInterrupt):
                self.owner.create_development_evidence_key(self.destination)
        # Neither a private temporary name nor the destination remains.
        self.assertEqual(self.names(), [])
        self.assertFalse(self.destination.exists())

    def test_interrupt_with_failed_cleanup_is_reported_as_unconfirmed(self):
        real_unlink = os.unlink

        def unlink(path, **kwargs):
            if str(path).startswith(".key-"):
                raise OSError(5, "injected EIO")
            return real_unlink(path, **kwargs)

        with (
            unittest.mock.patch.object(
                self.owner.os, "fsync", side_effect=KeyboardInterrupt()
            ),
            unittest.mock.patch.object(self.owner.os, "unlink", unlink),
        ):
            self.assertCode("key_create_unconfirmed")
        # Truthfully: the private temporary entry remains; no destination.
        remaining = self.names()
        self.assertEqual(len(remaining), 1)
        self.assertTrue(remaining[0].startswith(".key-"))
        self.assertFalse(self.destination.exists())

    def test_final_directory_fsync_failure_removes_only_this_operations_file(self):
        # Codex probe (codex-k2-index-boundaries-a2bccf858.json): EIO from the
        # final directory fsync after the link and temporary unlink.
        with self.fsync_failing(2):
            self.assertCode("key_create_failed")
        self.assertEqual(self.names(), [])

    def test_concurrent_winner_after_the_link_is_preserved_by_cleanup(self):
        real = os.fsync
        calls = []

        def fsync(descriptor):
            calls.append(descriptor)
            if len(calls) == 2:
                os.rename(self.destination, self.base / "ours.key")
                self.destination.write_bytes(b"winner")
                raise OSError(5, "injected EIO")
            return real(descriptor)

        with unittest.mock.patch.object(self.owner.os, "fsync", fsync):
            self.assertCode("key_create_failed")
        self.assertEqual(self.destination.read_bytes(), b"winner")
        self.assertEqual(self.names(), ["ed25519.key"])

    def test_failure_during_cleanup_is_reported_as_unconfirmed(self):
        with self.fsync_failing(2, 3):
            error = self.assertCode("key_create_unconfirmed")
        self.assertNotIn("private", str(error))
        real_unlink = os.unlink

        def unlink(path, **kwargs):
            if path == "ed25519.key":
                raise OSError(5, "injected EIO")
            return real_unlink(path, **kwargs)

        with (
            self.fsync_failing(2),
            unittest.mock.patch.object(self.owner.os, "unlink", unlink),
        ):
            self.assertCode("key_create_unconfirmed")
        # The complete document of this operation remains, untrusted.
        parse_development_evidence_key(self.destination.read_bytes())
        self.assertEqual(self.names(), ["ed25519.key"])

    def mutate_before_link(self, mutate):
        real = os.fsync
        calls = []

        def fsync(descriptor):
            result = real(descriptor)
            calls.append(descriptor)
            if len(calls) == 1:
                mutate()
            return result

        return unittest.mock.patch.object(self.owner.os, "fsync", fsync)

    def test_parent_replacement_redirect_or_permission_change_refuses(self):
        held = self.base / "held"

        def replace():
            os.rename(self.directory, held)
            self.directory.mkdir(mode=0o700)

        def redirect():
            os.rename(self.directory, held)
            self.directory.symlink_to(held, target_is_directory=True)

        for name, mutate in (
            ("replace", replace),
            ("redirect", redirect),
            ("permissions", lambda: self.directory.chmod(0o750)),
        ):
            with self.subTest(mutation=name):
                with self.mutate_before_link(mutate):
                    self.assertCode("key_destination_changed")
                if self.directory.is_symlink():
                    self.directory.unlink()
                elif name == "permissions":
                    self.directory.chmod(0o700)
                    self.assertEqual(self.names(), [])
                    continue
                else:
                    self.assertEqual(self.names(), [])
                    self.directory.rmdir()
                self.assertEqual(self.names(held), [])
                os.rename(held, self.directory)

    def test_parent_replacement_after_the_link_removes_the_detached_file(self):
        held = self.base / "held"
        real = os.fsync
        calls = []

        def fsync(descriptor):
            result = real(descriptor)
            calls.append(descriptor)
            if len(calls) == 2:
                os.rename(self.directory, held)
                self.directory.mkdir(mode=0o700)
            return result

        with unittest.mock.patch.object(self.owner.os, "fsync", fsync):
            self.assertCode("key_destination_changed")
        self.assertEqual(self.names(held), [])
        self.assertEqual(self.names(), [])

    def test_unsafe_destinations_refuse_and_create_nothing(self):
        self.directory.chmod(0o750)
        self.assertCode("key_destination_invalid")
        self.directory.chmod(0o700)
        for destination in (Path("relative.key"), self.directory / ".." / "x.key"):
            self.assertCode("key_destination_invalid", destination)
        link = self.base / "link"
        link.symlink_to(self.directory, target_is_directory=True)
        self.assertCode("key_destination_invalid", link / "x.key")
        self.assertEqual(self.names(), [])

    def test_no_production_code_calls_the_creation_owner_except_the_command(self):
        import ast

        root = Path(self.owner.__file__).resolve().parents[1]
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
                    callers.append(path.relative_to(root).as_posix())
        self.assertLessEqual(set(callers), {"cli/development_evidence.py"})


def _blob(tag: str, media_type: str = "application/json") -> BlobRef:
    import hashlib

    content = tag.encode()
    return BlobRef(
        hashlib.sha256(content).hexdigest(), len(content), media_type=media_type
    )


def _context(**changes):
    from literate_ai.security.evidence.records import EvidenceRunContext

    values = dict(
        invocation_id="a" * 32,
        repository=_SCOPE["repository"],
        revision="b" * 40,
        workflow=_WORKFLOW,
        target=_TARGET,
        started_at=100,
        finished_at=200,
    )
    values.update(changes)
    return EvidenceRunContext(**values)


def _run(*, status="passed", **context):
    from literate_ai.security.evidence.records import DerivationRun, EvidenceArtifact

    return DerivationRun(
        _context(**context),
        _blob("receipt"),
        (EvidenceArtifact("binding", _blob("binding")),),
        _blob("journal"),
        status,
    )


class PurposeBoundSignerTests(unittest.TestCase):
    """S4d item 4: the development key signs ONLY its declared purpose.

    Every refusal happens before a signature is computed (the raw signer's
    ``sign`` is patched to fail), and a release-shaped statement is refused.
    """

    def setUp(self):
        self.key = parse_development_evidence_key(
            development_evidence_key_document(_SEED)
        )
        self.signer = self.key.signer(**_SCOPE)

    def statement(self, predicate) -> bytes:
        from literate_ai.security.evidence.statements import EvidenceStatement

        return EvidenceStatement(predicate).to_bytes()

    def test_in_scope_statements_sign_and_verify(self):
        from literate_ai.security.evidence.ed25519 import verify_ed25519_envelope
        from literate_ai.security.evidence.records import EvidenceLocator
        from literate_ai.security.evidence.statements import STATEMENT_MEDIA_TYPE

        for predicate in (
            _run(),
            EvidenceLocator("literate-ai-local-dev", _blob("receipt"), 900),
        ):
            payload = self.statement(predicate)
            envelope = self.signer.sign(STATEMENT_MEDIA_TYPE, payload)
            verified = verify_ed25519_envelope(
                envelope,
                trusted_public_keys=(self.key.public_key,),
                expected_payload_type=STATEMENT_MEDIA_TYPE,
            )
            self.assertEqual(verified.payload, payload)

    def test_every_other_purpose_is_refused_before_signing(self):
        from literate_ai.security.evidence.records import (
            DSSE_MEDIA_TYPE,
            EvidenceArtifact,
            EvidenceLocator,
            EvidenceMatrix,
            PlatformRun,
        )
        from literate_ai.security.evidence.statements import STATEMENT_MEDIA_TYPE

        other = canonical_identity({"fixture": "other"})
        canonical = self.statement(_run())
        cases = {
            "release repository": (
                STATEMENT_MEDIA_TYPE,
                self.statement(_run(repository="github.com/example/release")),
            ),
            "another development project": (
                STATEMENT_MEDIA_TYPE,
                self.statement(_run(repository="literate-ai-local-dev:other")),
            ),
            "other workflow": (
                STATEMENT_MEDIA_TYPE,
                self.statement(_run(workflow=other)),
            ),
            "other target": (STATEMENT_MEDIA_TYPE, self.statement(_run(target=other))),
            "failed status": (
                STATEMENT_MEDIA_TYPE,
                self.statement(_run(status="failed")),
            ),
            "platform run": (
                STATEMENT_MEDIA_TYPE,
                self.statement(
                    PlatformRun(
                        _context(),
                        _blob("receipt"),
                        _blob("derivation", DSSE_MEDIA_TYPE),
                        _blob("environment"),
                        (EvidenceArtifact("check", _blob("check")),),
                        "passed",
                    )
                ),
            ),
            "release matrix": (
                STATEMENT_MEDIA_TYPE,
                self.statement(
                    EvidenceMatrix(
                        _context(),
                        _blob("receipt"),
                        ("linux",),
                        (EvidenceArtifact("linux", _blob("cell", DSSE_MEDIA_TYPE)),),
                    )
                ),
            ),
            "release store locator": (
                STATEMENT_MEDIA_TYPE,
                self.statement(EvidenceLocator("release-store", _blob("receipt"), 900)),
            ),
            "other payload type": ("application/octet-stream", canonical),
            "not canonical": (STATEMENT_MEDIA_TYPE, canonical + b" "),
            "not a statement": (STATEMENT_MEDIA_TYPE, b"{}"),
            "not bytes": (STATEMENT_MEDIA_TYPE, canonical.decode()),
        }
        with unittest.mock.patch.object(
            Ed25519EvidenceSigner, "sign", side_effect=AssertionError("signed")
        ):
            for name, (payload_type, payload) in cases.items():
                with self.subTest(case=name):
                    with self.assertRaises(DevelopmentEvidenceKeyError) as raised:
                        self.signer.sign(payload_type, payload)
                    self.assertEqual(
                        raised.exception.code,
                        "development_evidence.key_purpose_refused",
                    )

    def test_signer_is_issued_only_for_a_development_scope(self):
        from literate_ai.adapters.development_evidence_key import (
            PurposeBoundDevelopmentSigner,
        )

        for name, change in {
            "release repository": {"repository": "github.com/example/release"},
            "bare prefix": {"repository": "literate-ai-local-dev:"},
            "release store": {"store_id": "release-store"},
            "untyped workflow": {"workflow": _WORKFLOW.uri},
        }.items():
            with self.subTest(case=name):
                with self.assertRaises(DevelopmentEvidenceKeyError) as raised:
                    self.key.signer(**{**_SCOPE, **change})
                self.assertEqual(
                    raised.exception.code, "development_evidence.key_scope_invalid"
                )
        with self.assertRaises(TypeError):
            PurposeBoundDevelopmentSigner(
                object(), Ed25519EvidenceSigner(_SEED), **_SCOPE
            )
        import copy
        import pickle

        for action in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.subTest(action=action.__name__):
                with self.assertRaises(DevelopmentEvidenceKeyError):
                    action(self.signer)
        self.assertNotIn(_SEED.hex(), repr(self.signer))
        self.assertFalse(hasattr(self.signer, "_private_key"))

"""Revocations are re-read on every recheck and their observed history is held."""

from __future__ import annotations

import unittest

from literate_ai.adapters.release_evidence import live_revocation_state
from literate_ai.contracts import canonical_json_bytes
from literate_ai.contracts.identity import canonical_identity
from literate_ai.security.evidence.trust import EvidenceRevocations


def _document(issued_at, keys=()):
    return (
        canonical_json_bytes(
            EvidenceRevocations(
                issued_at, issued_at + 1000, tuple(keys), (), ()
            ).to_dict()
        )
        + b"\n"
    )


class _Store:
    def __init__(self, documents):
        self.documents = documents

    def revocation_versions(self):
        return sorted(self.documents)

    def get_named(self, name):
        return self.documents[
            int(name.removeprefix("revocations-").removesuffix(".json"))
        ]


class LiveRevocationStateTests(unittest.TestCase):
    def setUp(self):
        self.documents = {1: _document(100)}
        self.state = live_revocation_state(lambda: _Store(self.documents), lambda: 150)

    def test_each_recheck_reads_the_newest_version(self):
        self.assertEqual(self.state().revocations.issued_at, 100)
        key = canonical_identity("revoked-key")
        self.documents[2] = _document(110, (key,))
        self.assertEqual(self.state().revocations.key_identities, (key,))
        with self.assertRaises(ValueError):
            self.state.require_unchanged()

    def test_same_version_replacement_or_changed_prefix_refuses(self):
        self.state()
        self.documents[1] = _document(101)
        with self.assertRaises(ValueError):
            self.state()

    def test_dropped_versions_refuse(self):
        self.documents[2] = _document(110)
        self.state()
        del self.documents[2]
        with self.assertRaises(ValueError):
            self.state()

    def test_an_unchanged_history_is_accepted(self):
        self.state()
        self.state.require_unchanged()


if __name__ == "__main__":
    unittest.main()

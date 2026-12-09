"""Downloaded artifact ZIPs are read only within finite resource bounds."""

from __future__ import annotations

import hashlib
import io
import struct
import unittest
import zipfile

from literate_ai.adapters.github_run_provenance import _single_member, _wheel_identity
from literate_ai.application.receipt_evidence_pipeline import (
    ZIP_MAX_MEMBER_BYTES,
    ZIP_MAX_MEMBERS,
    ReceiptEvidencePipelineError,
    bounded_zip_members,
)


def _zip(members, compression=zipfile.ZIP_DEFLATED):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=compression) as bundle:
        for name, content in members:
            bundle.writestr(name, content)
    return stream.getvalue()


def _understate(archive: bytes, declared: int) -> bytes:
    """Rewrite every header so the member declares fewer bytes than it holds."""

    data = bytearray(archive)
    local = data.find(b"PK\x03\x04")
    struct.pack_into("<I", data, local + 22, declared)
    central = data.find(b"PK\x01\x02")
    struct.pack_into("<I", data, central + 24, declared)
    return bytes(data)


class ZipBoundTests(unittest.TestCase):
    def refuse(self, code, archive):
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            bounded_zip_members(archive)
        self.assertEqual(caught.exception.code, code)

    def test_exact_members_and_digests_are_preserved(self):
        content = b"<testsuite tests='9'/>" * 20
        outer = _zip([("job.zip", content)])
        self.assertEqual(_single_member(outer, "job.zip"), content)
        wheel = _zip([("w-1.0-py3-none-any.whl", b"wheel"), ("manifest.json", b"{}")])
        self.assertEqual(
            _wheel_identity(wheel), "sha256:" + hashlib.sha256(b"wheel").hexdigest()
        )

    def test_a_declared_bomb_refuses_before_reading(self):
        bomb = _zip([("job.zip", b"\0" * (ZIP_MAX_MEMBER_BYTES + 1))])
        self.assertLess(len(bomb), 64 * 1024)
        self.refuse("pipeline.archive_bounds", bomb)
        with self.assertRaises(ReceiptEvidencePipelineError):
            _single_member(bomb, "job.zip")

    def test_a_member_expanding_beyond_its_declaration_refuses(self):
        archive = _understate(_zip([("job.zip", b"\0" * 100_000)]), 10)
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            bounded_zip_members(archive)
        self.assertIn(
            caught.exception.code,
            {"pipeline.archive_bounds", "pipeline.archive_invalid"},
        )

    def test_too_many_members_refuse(self):
        archive = _zip(
            [(f"m{index}", b"") for index in range(ZIP_MAX_MEMBERS + 1)],
            compression=zipfile.ZIP_STORED,
        )
        self.refuse("pipeline.archive_bounds", archive)

    def test_an_aggregate_over_the_bound_refuses(self):
        archive = _zip(
            [(f"m{index}", b"\0" * ZIP_MAX_MEMBER_BYTES) for index in range(5)]
        )
        self.refuse("pipeline.archive_bounds", archive)


if __name__ == "__main__":
    unittest.main()

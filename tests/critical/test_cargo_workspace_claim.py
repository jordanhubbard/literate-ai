"""Short Cargo workspace names never let two identities share one directory.

The workspace name is a 16-character prefix of a 64-character identity. These
tests force two identities with one prefix and show that the claim is atomic
across threads and processes, that reuse requires the complete identity, and
that unexpected state fails closed instead of being adopted.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.lifecycle import standard_cargo
from literate_ai.adapters.lifecycle.standard_cargo import (
    CARGO_WORKSPACE_PREFIX_LENGTHS,
    claim_cargo_workspace,
)
from literate_ai.adapters.lifecycle.standard_local import LocalStandardLifecycleError

_SHORT, _LONG = CARGO_WORKSPACE_PREFIX_LENGTHS
_REPOSITORY = Path(__file__).resolve().parents[2]


def _sharing(prefix: str, *tails: str) -> tuple[str, ...]:
    return tuple(prefix + tail * (64 - len(prefix)) for tail in tails)


_CLAIMANT = """
import json, sys, time
from pathlib import Path
from literate_ai.adapters.lifecycle.standard_cargo import claim_cargo_workspace
root, digest, go = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
deadline = time.monotonic() + 30
while not go.exists():
    if time.monotonic() > deadline:
        raise SystemExit("start signal missing")
    time.sleep(0.001)
workspace = claim_cargo_workspace(root, digest)
print(json.dumps({"digest": digest, "workspace": str(workspace)}))
"""


class CargoWorkspaceClaimTests(unittest.TestCase):
    def assert_owned(self, workspace: Path, digest: str) -> None:
        key = workspace.with_name(workspace.name + ".key")
        self.assertEqual(key.read_text(encoding="ascii"), digest)
        self.assertTrue(digest.startswith(workspace.name))

    def test_same_identity_reuses_its_claim(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (digest,) = _sharing("1" * _SHORT, "2")
            first = claim_cargo_workspace(root, digest)
            self.assertEqual(claim_cargo_workspace(root, digest), first)
            self.assertEqual(first.name, digest[:_SHORT])
            self.assert_owned(first, digest)

    def test_shared_prefixes_fall_back_to_longer_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = _sharing("a" * _SHORT, "b", "c")
            (third,) = _sharing(second[:_LONG], "d")
            claimed = [
                claim_cargo_workspace(root, digest) for digest in (first, second)
            ]
            claimed.append(claim_cargo_workspace(root, third))
            self.assertEqual(
                [path.name for path in claimed],
                [first[:_SHORT], second[:_LONG], third],
            )
            for workspace, digest in zip(claimed, (first, second, third), strict=True):
                self.assert_owned(workspace, digest)
            # Every identity keeps returning its own directory.
            for workspace, digest in zip(claimed, (first, second, third), strict=True):
                self.assertEqual(claim_cargo_workspace(root, digest), workspace)

    def test_waiting_claimant_sees_the_published_claim(self) -> None:
        """The review interleaving: both identities see the prefix as unclaimed.

        The first claimant is held after it has found no claim and before it
        publishes one. The second must not decide anything about that name
        until the first has published, and then must take a longer name.
        """

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = _sharing("e" * _SHORT, "1", "2")
            holding, release = threading.Event(), threading.Event()
            reads: list[tuple[str, str | None]] = []
            publish = standard_cargo._publish_cargo_claim
            read = standard_cargo._read_cargo_claim

            def held_publish(parent, name, digest):
                if digest == first:
                    holding.set()
                    if not release.wait(10):
                        raise AssertionError("first claimant was never released")
                publish(parent, name, digest)

            def recorded_read(key):
                value = read(key)
                reads.append((threading.current_thread().name, value))
                return value

            results: dict[str, Path] = {}
            errors: list[BaseException] = []

            def claim(digest):
                try:
                    results[digest] = claim_cargo_workspace(root, digest)
                except BaseException as exc:  # reported on the main thread
                    errors.append(exc)

            with (
                patch.object(standard_cargo, "_publish_cargo_claim", held_publish),
                patch.object(standard_cargo, "_read_cargo_claim", recorded_read),
            ):
                one = threading.Thread(target=claim, args=(first,), name="first")
                two = threading.Thread(target=claim, args=(second,), name="second")
                one.start()
                self.assertTrue(holding.wait(10))
                two.start()
                time.sleep(0.5)
                # The second claimant is blocked on the prefix lock: it has not
                # even read the claim file the first one is about to publish.
                self.assertTrue(two.is_alive())
                self.assertNotIn("second", [name for name, _ in reads])
                release.set()
                one.join(20)
                two.join(20)
            self.assertFalse(one.is_alive() or two.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results[first].name, first[:_SHORT])
            self.assertEqual(results[second].name, second[:_LONG])
            self.assertIn(("second", first), reads)
            self.assert_owned(results[first], first)
            self.assert_owned(results[second], second)

    def test_concurrent_processes_never_share_a_workspace(self) -> None:
        """Real processes released together, two identities per shared prefix."""

        for round_number in range(4):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "objects"
                go = Path(directory) / "go"
                digests = _sharing(f"{round_number:x}" * _SHORT, "7", "8")
                environment = dict(os.environ)
                environment["PYTHONPATH"] = os.pathsep.join(
                    [str(_REPOSITORY / "src"), str(_REPOSITORY)]
                    + [environment["PYTHONPATH"]] * ("PYTHONPATH" in environment)
                )
                processes = [
                    subprocess.Popen(
                        [sys.executable, "-c", _CLAIMANT, str(root), digest, str(go)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        env=environment,
                        text=True,
                    )
                    for digest in digests * 3
                ]
                try:
                    time.sleep(0.5)
                    go.write_text("go")
                    outputs = [process.communicate(timeout=60) for process in processes]
                finally:
                    for process in processes:
                        if process.poll() is None:
                            process.kill()
                            process.wait()
                for process, (_stdout, stderr) in zip(processes, outputs, strict=True):
                    self.assertEqual(process.returncode, 0, stderr)
                claims = [json.loads(stdout) for stdout, _stderr in outputs]
                owners: dict[str, set[str]] = {}
                for claim in claims:
                    owners.setdefault(claim["digest"], set()).add(claim["workspace"])
                # One directory per identity, and no directory for two.
                self.assertEqual({len(paths) for paths in owners.values()}, {1})
                workspaces = [next(iter(owners[digest])) for digest in digests]
                self.assertEqual(len(set(workspaces)), len(digests))
                self.assertEqual(
                    sorted(len(Path(path).name) for path in workspaces), [_SHORT, _LONG]
                )
                for workspace, digest in zip(workspaces, digests, strict=True):
                    self.assert_owned(Path(workspace), digest)

    def test_unexpected_state_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (digest,) = _sharing("f" * _SHORT, "0")
            parent = root / "cw"
            parent.mkdir()
            # A directory nobody claimed is never adopted.
            (parent / digest[:_SHORT]).mkdir()
            with self.assertRaisesRegex(LocalStandardLifecycleError, "without a claim"):
                claim_cargo_workspace(root, digest)
            (parent / digest[:_SHORT]).rmdir()
            # A partial or foreign key is not treated as a prefix collision.
            (parent / f"{digest[:_SHORT]}.key").write_text(digest[:40])
            with self.assertRaisesRegex(
                LocalStandardLifecycleError, "claim is invalid"
            ):
                claim_cargo_workspace(root, digest)
            (parent / f"{digest[:_SHORT]}.key").unlink()
            try:
                (parent / f"{digest[:_SHORT]}.key").symlink_to(root / "elsewhere")
            except OSError:
                pass
            else:
                with self.assertRaisesRegex(
                    LocalStandardLifecycleError, "claim is unsafe"
                ):
                    claim_cargo_workspace(root, digest)
            for invalid in ("A" * 64, "a" * 63, "../" + "a" * 61):
                with self.assertRaisesRegex(
                    LocalStandardLifecycleError, "identity is invalid"
                ):
                    claim_cargo_workspace(root, invalid)

    def test_interrupted_publication_leaves_no_claim(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (digest,) = _sharing("9" * _SHORT, "3")
            with patch.object(
                standard_cargo.os, "replace", side_effect=OSError("interrupted")
            ):
                with self.assertRaisesRegex(OSError, "interrupted"):
                    claim_cargo_workspace(root, digest)
            self.assertEqual(list((root / "cw").iterdir()), [])
            self.assert_owned(claim_cargo_workspace(root, digest), digest)


if __name__ == "__main__":
    unittest.main()

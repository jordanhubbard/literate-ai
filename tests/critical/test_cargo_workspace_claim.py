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

# Exact private environment for claimant children. Nothing is inherited from the
# ambient process: the import path is named here, and only Windows' SYSTEMROOT
# (which the interpreter needs to initialise) is copied, by name.
_CLAIMANT_PLATFORM_VARIABLES = ("SYSTEMROOT",) if os.name == "nt" else ()


def _claimant_environment() -> dict[str, str]:
    environment = {
        "PYTHONPATH": os.pathsep.join([str(_REPOSITORY / "src"), str(_REPOSITORY)]),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUTF8": "1",
    }
    for name in _CLAIMANT_PLATFORM_VARIABLES:
        if name not in os.environ:
            raise AssertionError(f"{name} is required to start a Windows child")
        environment[name] = os.environ[name]
    return environment


class CargoClaimantEnvironmentTests(unittest.TestCase):
    """The claimant children's environment is exact and never inherited."""

    _SENTINEL = "LITAI_TEST_AMBIENT_SENTINEL"

    def test_environment_is_independent_of_ambient_variables(self) -> None:
        expected = _claimant_environment()
        for name, ambient in (
            # Windows CI has no ambient PYTHONPATH; Linux make sets one.
            ("unset", None),
            ("foreign", os.pathsep.join(["/ambient/one", "/ambient/two"])),
        ):
            with self.subTest(pythonpath=name):
                with patch.dict(os.environ, {self._SENTINEL: "ambient"}):
                    if ambient is None:
                        os.environ.pop("PYTHONPATH", None)
                    else:
                        os.environ["PYTHONPATH"] = ambient
                    self.assertEqual(_claimant_environment(), expected)
        self.assertNotIn(self._SENTINEL, expected)
        self.assertEqual(
            set(expected) - set(_CLAIMANT_PLATFORM_VARIABLES),
            {
                "PYTHONPATH",
                "PYTHONDONTWRITEBYTECODE",
                "PYTHONHASHSEED",
                "PYTHONNOUSERSITE",
                "PYTHONUTF8",
            },
        )

    def test_child_does_not_inherit_ambient_variables(self) -> None:
        # Negative control on inheritance: an ambient sentinel and a foreign
        # PYTHONPATH must not reach a child started with the private fixture.
        probe = (
            "import json, os, sys; "
            "from literate_ai.adapters.lifecycle import standard_cargo; "
            "print(json.dumps({'sentinel': os.environ.get(sys.argv[1]), "
            "'pythonpath': os.environ.get('PYTHONPATH'), "
            "'module': standard_cargo.__file__}))"
        )
        with patch.dict(
            os.environ,
            {self._SENTINEL: "ambient", "PYTHONPATH": "/ambient/only"},
        ):
            environment = _claimant_environment()
            result = subprocess.run(
                [sys.executable, "-c", probe, self._SENTINEL],
                capture_output=True,
                env=environment,
                text=True,
                timeout=60,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        observed = json.loads(result.stdout)
        self.assertIsNone(observed["sentinel"])
        self.assertEqual(observed["pythonpath"], environment["PYTHONPATH"])
        self.assertTrue(
            Path(observed["module"]).resolve().is_relative_to(_REPOSITORY / "src")
        )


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
                environment = _claimant_environment()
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

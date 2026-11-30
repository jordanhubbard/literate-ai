"""Worker E4 evidence handoff: bounded fixture and stub-transport controls.

Every archive is produced by the REAL producer from a REAL small evidence run.
The worker, its transport and its process runner are labelled stubs. Nothing
reaches a real worker or the real transport.
"""

from __future__ import annotations

import gzip
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import literate_ai.project_releases as project_releases
from literate_ai import worker_evidence_handoff as handoff
from literate_ai.adapters.release_worker_checkout import ReleaseWorkerCheckout
from literate_ai.adapters.ssh_transport import SshProcessResult
from literate_ai.application.receipt_evidence_steps import (
    POSIX_GATE_SUITE,
    WINDOWS_GATE_SUITE,
    WINDOWS_RELEASE_GATES,
    reviewed_gate_pins,
    reviewed_release_gates,
)
from literate_ai.contracts.execution_dispatch import (
    ExecutionRequirements,
    ExecutionWorker,
    ExecutionWorkerKind,
)
from literate_ai.evidence_ledger import open_run
from literate_ai.project_releases import ProjectReleaseError

REPOSITORY = Path(__file__).resolve().parents[2]
HEAD = "c" * 40
WINDOWS_ARGV = ("python", "scripts/windows_release_gate.py")
POSIX_ARGV = ("make", "release-check")
CLEAN = {"OBJ_DIR": "", "LITAI_EVIDENCE_RUN": "", "LITAI_EVIDENCE_PARENT": ""}


def _route(os_family: str):
    if os_family == "windows":
        suite, gates = WINDOWS_GATE_SUITE, tuple(WINDOWS_RELEASE_GATES)
        argv, actual = WINDOWS_ARGV, ["C:\\w\\scripts\\windows_release_gate.py"]
    else:
        suite, gates = POSIX_GATE_SUITE, tuple(reviewed_release_gates(REPOSITORY))
        argv = POSIX_ARGV
        actual = ["/w/scripts/run_checkpointed_gates.py", "gates", *gates]
    return suite, gates, argv, actual


def _script(command: str) -> str:
    """The plain script of a reserved command (Windows commands are encoded)."""

    import base64
    import re

    match = re.search(r"-EncodedCommand (\S+)", command)
    if match:
        command = base64.b64decode(match.group(1)).decode("utf-16-le")
    inner = re.search(r"FromBase64String\('([^']+)'\)", command)
    if inner:
        return gzip.decompress(base64.b64decode(inner.group(1))).decode("utf-8")
    return command


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        patcher = mock.patch.dict(os.environ, CLEAN)
        patcher.start()
        self.addCleanup(patcher.stop)

    def produce(
        self,
        os_family: str = "windows",
        *,
        token: str,
        head: str = HEAD,
        state: str = "passed",
        pins=None,
        actual=None,
        name: str = "worker",
    ) -> bytes:
        """The real producer over a real small evidence run of the route."""

        suite, gates, argv, default_actual = _route(os_family)
        resolved = (
            reviewed_gate_pins(REPOSITORY, suite, gates) if pins is None else pins
        )
        project = self.base / name
        project.mkdir()
        run = open_run(project, operation="release.gates")
        for gate in gates:
            with run.node(
                f"release/gate/{suite}/{gate}",
                operation="release.gate.checkpoint",
                pins={"gate": gate, "pin": resolved[gate]},
            ):
                pass
        run.close(state)
        environment = handoff.instrumentation_overlay(
            token=token, declared_invocation=argv
        )
        environment[handoff.HANDOFF_VARIABLE] = str(project / "handoff.tar.gz")
        written = handoff.produce_from_environment(
            run.root,
            head=head,
            suite=suite,
            gates=gates,
            gate_pins=resolved,
            run_id=str(run.run_id),
            run_state=state,
            environment=environment,
            executable=(
                WINDOWS_EXECUTABLE
                if os_family == "windows"
                else "/opt/python/bin/python3"
            ),
            argv=default_actual if actual is None else actual,
        )
        self.assertTrue(written)
        return (project / "handoff.tar.gz").read_bytes()

    def expectations(self, os_family="windows"):
        suite, gates, argv, _actual = _route(os_family)
        return {
            "head": HEAD,
            "declared_invocation": argv,
            "suite": suite,
            "gates": gates,
            "gate_pins": reviewed_gate_pins(REPOSITORY, suite, gates),
        }


TOKEN = "a" * 32
WINDOWS_EXECUTABLE = "C:\\Python312\\python.exe"
OTHER = "b" * 32


class VerificationTests(_Fixture):
    def verify(self, content, *, token=TOKEN, seal=None, os_family="windows"):
        return handoff.verify_worker_evidence(
            content,
            seal_digest=seal or handoff._sha256(content),
            nonce=token,
            **self.expectations(os_family),
        )

    def test_a_real_windows_and_posix_handoff_verifies(self) -> None:
        for os_family in ("windows", "linux"):
            with self.subTest(route=os_family):
                content = self.produce(os_family, token=TOKEN, name=os_family)
                outcome = self.verify(content, os_family=os_family)
                self.assertEqual(outcome.state, "verified")
                # Both invocations are bound, never asserted equal.
                manifest = outcome.manifest
                self.assertNotEqual(
                    manifest["declared_invocation"],
                    manifest["actual_invocation"]["argv"],
                )

    def test_digest_nonce_and_other_run_mismatches_are_refused(self) -> None:
        content = self.produce(token=TOKEN)
        cases = {
            "refused:digest": self.verify(content, seal="sha256:" + "0" * 64),
            "refused:nonce": self.verify(content, token=OTHER),
        }
        # Another run's archive at another head, or older gate pins.
        stale = self.produce(token=TOKEN, head="d" * 40, name="stale")
        cases["refused:head"] = self.verify(stale)
        suite, gates, _argv, _actual = _route("windows")
        old = dict.fromkeys(gates, "sha256:" + "1" * 64)
        cases["refused:pins"] = self.verify(
            self.produce(token=TOKEN, pins=old, name="old")
        )
        failed = self.produce(token=TOKEN, state="failed", name="failed")
        cases["refused:ledger"] = self.verify(failed)
        for expected, outcome in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(outcome.state, expected)

    def test_invocation_normalisation_binds_both_representations(self) -> None:
        windows = self.verify(
            self.produce(
                token=TOKEN, actual=["C:\\w\\scripts\\windows_release_gate.py"]
            )
        )
        self.assertEqual(windows.state, "verified")
        cases = {
            "other script": dict(actual=["C:\\w\\evil.py"]),
            "filtered windows run": dict(
                actual=["C:\\w\\scripts\\windows_release_gate.py", "--steps", "lint"]
            ),
        }
        for name, options in cases.items():
            with self.subTest(case=name):
                outcome = self.verify(
                    self.produce(token=TOKEN, name=name.replace(" ", "-"), **options)
                )
                self.assertEqual(outcome.state, "refused:invocation")
        _suite, gates, _argv, _actual = _route("linux")
        subset = ["/w/scripts/run_checkpointed_gates.py", "gates", *gates[:-1]]
        extra = ["/w/scripts/run_checkpointed_gates.py", "gates", "--x", "1", *gates]
        for name, actual in {"posix subset": subset, "posix filter": extra}.items():
            with self.subTest(case=name):
                outcome = self.verify(
                    self.produce(
                        "linux", token=TOKEN, actual=actual, name=name.replace(" ", "-")
                    ),
                    os_family="linux",
                )
                self.assertEqual(outcome.state, "refused:invocation")
        content = self.produce(token=TOKEN, name="declared")
        declared = handoff.verify_worker_evidence(
            content,
            seal_digest=handoff._sha256(content),
            nonce=TOKEN,
            **{**self.expectations(), "declared_invocation": ("py", "x.py")},
        )
        self.assertEqual(declared.state, "refused:invocation")
        with mock.patch.object(handoff, "MINIMUM_WORKER_PYTHON", (9, 0)):
            self.assertEqual(
                self.verify(self.produce(token=TOKEN, name="runtime")).state,
                "refused:invocation",
            )

    def test_malformed_ledger_lines_refuse_with_a_typed_code(self) -> None:
        from literate_ai.evidence_ledger import EVIDENCE_NODE_SCHEMA

        good = self.produce(token=TOKEN, name="base")
        members = handoff._bounded_members(good)
        manifest = json.loads(members.pop(handoff.HANDOFF_MANIFEST))
        run_id = manifest["run_id"]
        node = {"schema": EVIDENCE_NODE_SCHEMA, "run_id": run_id}
        bad_lines = {
            "non-object": "[]",
            "not json": "{",
            "unknown schema": json.dumps({"schema": "other@1", "run_id": run_id}),
            "missing fields": json.dumps(node),
            "wrong types": json.dumps(
                {**node, "node_id": 1, "path": "p", "state": "passed", "pins": {}}
            ),
        }
        for name, line in bad_lines.items():
            with self.subTest(case=name):
                changed = dict(members)
                ledger = f"run/{handoff.LEDGER_NAME}"
                changed[ledger] = changed[ledger] + line.encode() + b"\n"
                manifest["files"] = [
                    {"path": key, "sha256": handoff._sha256(value), "bytes": len(value)}
                    for key, value in sorted(changed.items())
                ]
                content = handoff._archive(
                    [
                        *changed.items(),
                        (handoff.HANDOFF_MANIFEST, json.dumps(manifest).encode()),
                    ]
                )
                self.assertEqual(self.verify(content).state, "refused:ledger")

    def test_seal_parsing_is_bound_to_the_token(self) -> None:
        digest = "sha256:" + "2" * 64
        self.assertEqual(
            handoff.parse_seal(
                f"x\nlitai-worker-evidence {TOKEN} {digest} 9\n".encode(), TOKEN
            ),
            (digest, 9),
        )
        self.assertEqual(
            handoff.parse_seal(
                f"litai-worker-evidence {TOKEN} absent\n".encode(), TOKEN
            ),
            "absent",
        )
        self.assertIsNone(
            handoff.parse_seal(
                f"litai-worker-evidence {OTHER} absent\n".encode(), TOKEN
            )
        )
        self.assertIsNone(handoff.parse_seal(b"no seal\n", TOKEN))


class BoundsTests(_Fixture):
    """Every bound refuses BEFORE any member content is read."""

    @staticmethod
    def archive(members):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            for info, content in members:
                tar.addfile(info, None if content is None else io.BytesIO(content))
        return gzip.compress(raw.getvalue())

    @staticmethod
    def regular(name, content=b"x"):
        info = tarfile.TarInfo(name)
        info.size = len(content)
        return info, content

    def refused(self, content, code):
        with mock.patch.object(
            tarfile.TarFile, "extractfile", side_effect=AssertionError("read")
        ):
            outcome = handoff.verify_worker_evidence(
                content,
                seal_digest=handoff._sha256(content),
                nonce=TOKEN,
                **self.expectations(),
            )
        self.assertEqual(outcome.state, f"refused:{code}")

    def test_each_bound_refuses_before_extraction(self) -> None:
        link = tarfile.TarInfo("run/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        directory = tarfile.TarInfo("run/dir")
        directory.type = tarfile.DIRTYPE
        cases = {
            "link": (self.archive([(link, None)]), "shape"),
            "special": (self.archive([(directory, None)]), "shape"),
            "traversal": (self.archive([self.regular("../escape")]), "shape"),
            "absolute": (self.archive([self.regular("/abs")]), "shape"),
        }
        for name, (content, code) in cases.items():
            with self.subTest(case=name):
                self.refused(content, code)
        self.refused(
            self.archive([self.regular("run/a"), self.regular("run/a")]), "shape"
        )
        with mock.patch.object(handoff, "MAXIMUM_MEMBERS", 2):
            self.refused(
                self.archive([self.regular(f"run/{index}") for index in range(3)]),
                "bounds",
            )
        with mock.patch.object(handoff, "MAXIMUM_MEMBER_BYTES", 4):
            self.refused(self.archive([self.regular("run/big", b"x" * 5)]), "bounds")
        with mock.patch.object(handoff, "MAXIMUM_EXPANDED_BYTES", 1024):
            self.refused(gzip.compress(b"\0" * 4096), "bounds")
        with mock.patch.object(handoff, "MAXIMUM_COMPRESSED_BYTES", 8):
            self.refused(gzip.compress(b"\0" * 64), "bounds")


class ReadbackTests(_Fixture):
    def attach(self, content):
        root = self.base / "evidence"
        node = root / "run-1" / "node-1"
        node.mkdir(parents=True)
        (node / "worker-evidence-handoff.tar.gz").write_bytes(content)
        entry = {
            "state": "verified",
            "digest": handoff._sha256(content),
            "locator": {
                "run_id": "run-1",
                "node_id": "node-1",
                "path": "worker-evidence-handoff.tar.gz",
                "nonce": TOKEN,
            },
        }
        return root, entry, node / "worker-evidence-handoff.tar.gz"

    def test_readback_redoes_every_check_and_never_trusts_the_label(self) -> None:
        content = self.produce(token=TOKEN)
        root, entry, path = self.attach(content)
        expectations = self.expectations()
        verified = handoff.reverify_attached_evidence(root, entry, **expectations)
        self.assertEqual(verified.state, "verified")
        # The label says verified, but the retained bytes changed.
        path.write_bytes(content + b"\0")
        self.assertEqual(
            handoff.reverify_attached_evidence(root, entry, **expectations).state,
            "refused:digest",
        )
        path.unlink()
        self.assertEqual(
            handoff.reverify_attached_evidence(root, entry, **expectations).state,
            "unknown:readback",
        )
        stale = {**entry, "locator": {**entry["locator"], "nonce": OTHER}}
        path.write_bytes(content)
        self.assertEqual(
            handoff.reverify_attached_evidence(root, stale, **expectations).state,
            "refused:nonce",
        )


class ContainmentTests(_Fixture):
    attach = ReadbackTests.attach

    def test_the_locator_cannot_escape_the_evidence_root(self) -> None:
        content = self.produce(token=TOKEN)
        root, entry, path = self.attach(content)
        expectations = self.expectations()
        outside = self.base / "outside" / "n1"
        outside.mkdir(parents=True)
        (outside / "worker-evidence-handoff.tar.gz").write_bytes(content)
        cases = {
            "traversal": {"run_id": "../outside", "node_id": "n1"},
            "absolute": {"run_id": str(self.base / "outside"), "node_id": "n1"},
            "dot": {"run_id": ".", "node_id": "node-1"},
            "separator path": {"path": "x/worker-evidence-handoff.tar.gz"},
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                changed = {**entry, "locator": {**entry["locator"], **change}}
                self.assertEqual(
                    handoff.reverify_attached_evidence(
                        root, changed, **expectations
                    ).state,
                    "refused:path",
                )
        # A symlinked ancestor inside the evidence root.
        (root / "linked").symlink_to(root / "run-1", target_is_directory=True)
        linked = {**entry, "locator": {**entry["locator"], "run_id": "linked"}}
        self.assertEqual(
            handoff.reverify_attached_evidence(root, linked, **expectations).state,
            "refused:path",
        )
        self.assertEqual(
            handoff.reverify_attached_evidence(root, entry, **expectations).state,
            "verified",
        )


class ProducerBoundsTests(_Fixture):
    def test_producer_bounds_and_shapes_leave_a_coded_absence(self) -> None:
        suite, gates, argv, actual = _route("windows")
        cases = {"bounds": "MAXIMUM_MEMBER_BYTES", "shape": None}
        for code, constant in cases.items():
            with self.subTest(code=code):
                run_root = self.base / f"run-{code}"
                run_root.mkdir()
                (run_root / "ledger.ndjson").write_bytes(b"{}\n" * 4)
                if constant is None:
                    (run_root / "link").symlink_to(run_root / "ledger.ndjson")
                destination = self.base / f"{code}.tar.gz"
                environment = handoff.instrumentation_overlay(
                    token=TOKEN, declared_invocation=argv
                )
                environment[handoff.HANDOFF_VARIABLE] = str(destination)
                patches = [mock.patch.object(handoff, constant, 4)] if constant else []
                for patch in patches:
                    patch.start()
                try:
                    written = handoff.produce_from_environment(
                        run_root,
                        head=HEAD,
                        suite=suite,
                        gates=gates,
                        gate_pins={},
                        run_id="r",
                        run_state="passed",
                        environment=environment,
                        argv=actual,
                    )
                finally:
                    for patch in patches:
                        patch.stop()
                self.assertFalse(written)
                self.assertFalse(destination.exists())
                self.assertEqual(
                    Path(f"{destination}.error").read_text(encoding="ascii"), code
                )
        self.assertEqual(
            handoff.parse_seal(
                f"litai-worker-evidence {TOKEN} absent bounds\n".encode(), TOKEN
            ),
            "absent:bounds",
        )


class OverlayTests(unittest.TestCase):
    def test_the_overlay_carries_only_the_reviewed_variables(self) -> None:
        overlay = handoff.instrumentation_overlay(
            token=TOKEN, declared_invocation=WINDOWS_ARGV
        )
        self.assertEqual(tuple(overlay), handoff.OVERLAY_VARIABLES)
        self.assertEqual(overlay[handoff.RECEIPT_EVIDENCE_VARIABLE], "enabled")
        self.assertEqual(
            overlay[handoff.HANDOFF_VARIABLE], f".git/litai-evidence-{TOKEN}.tar.gz"
        )

    def test_without_the_variables_the_producer_does_nothing(self) -> None:
        with mock.patch("subprocess.run", side_effect=AssertionError("ran")):
            self.assertFalse(
                handoff.produce_for_run(
                    object(),
                    suite="s",
                    gates=("g",),
                    run_state="passed",
                    environment={},
                )
            )

    def test_the_posix_gate_runner_is_unchanged_without_a_handoff(self) -> None:
        # test_checkpointing.main, the POSIX worker gate runner: the same run
        # and output with the real producer call and with a no-op in its place.
        from literate_ai import test_checkpointing

        outputs = []
        for producer in (None, lambda *args, **kwargs: False):
            with tempfile.TemporaryDirectory() as temporary:
                project = Path(temporary)
                make = project / "fake-make"
                make.write_text("#!/bin/sh\nexit 0\n")
                make.chmod(0o755)
                stdout, stderr = io.StringIO(), io.StringIO()
                patches = [mock.patch.dict(os.environ, CLEAN)]
                if producer is not None:
                    patches.append(
                        mock.patch(
                            "literate_ai.worker_evidence_handoff.produce_for_run",
                            producer,
                        )
                    )
                cwd = os.getcwd()
                try:
                    os.chdir(project)
                    for patch in patches:
                        patch.start()
                    with (
                        mock.patch("sys.stdout", stdout),
                        mock.patch("sys.stderr", stderr),
                    ):
                        status = test_checkpointing.main(
                            [
                                "gates",
                                "--state",
                                str(project / "state.json"),
                                "--make",
                                str(make),
                                "one",
                            ]
                        )
                finally:
                    for patch in reversed(patches):
                        patch.stop()
                    os.chdir(cwd)
                outputs.append(
                    (
                        status,
                        stdout.getvalue(),
                        stderr.getvalue().replace(str(project), "<root>"),
                        sorted(p.name for p in project.rglob("*.tar.gz")),
                    )
                )
        normalized = [
            (
                status,
                out,
                "\n".join(
                    line for line in err.splitlines() if "evidence root" not in line
                ),
                archives,
            )
            for status, out, err, archives in outputs
        ]
        self.assertEqual(normalized[0], normalized[1])
        self.assertEqual(normalized[0][0], 0)
        self.assertEqual(normalized[0][3], [])


def _ssh_worker(os_family: str) -> ExecutionWorker:
    """A REAL SSH-kind worker routed through a private transport (no reachability)."""

    return ExecutionWorker(
        "w",
        ExecutionWorkerKind.SSH,
        endpoint="user@host",
        workspace="~/.litai",
        requirements=ExecutionRequirements(os_family=os_family),
        lifecycle_executable="~/litai",
        transport="private-route",
    )


class _StubRunner:
    """Labelled stub of the bounded remote process runner."""

    def __init__(self, gate_result, scp=None) -> None:
        self.gate_result = gate_result
        self.discarded = []
        self.scp = scp
        self.copied = []

    def run(self, arguments, *, cwd, timeout_seconds, **_options):
        if arguments[0] == "scp" and self.scp is not None:
            # A stub scp: the REAL argv, served from the stub worker's files.
            source = arguments[-2].split(":", 1)[1]
            self.copied.append(source)
            Path(arguments[-1]).write_bytes(self.scp(source))
            return SshProcessResult(0, b"", b"")
        if arguments[0] == "discard":
            self.discarded.append(arguments[1])
            return SshProcessResult(0, b"", b"")
        return self.gate_result()


class ControllerTests(_Fixture):
    """The controller path with a stub worker, transport and runner."""

    def gate(
        self,
        os_family,
        *,
        seal,
        returncode=0,
        archive_for=None,
        requested=True,
        logs=None,
        log_seal="match",
        scp=False,
        forged_tail=False,
        native="same",
        binding="match",
    ):
        """``logs``: stream -> bytes the stub worker holds (default: small logs).

        ``native``: the exit marker's native code ("same" = ``returncode``,
        None = no marker). ``binding`` (Windows): ``match``, ``missing``,
        ``foreign``, ``malformed`` or ``mismatch`` interpreter binding line.

        ``log_seal``: ``match`` (the real digests), ``mismatch`` (wrong digest),
        ``absent`` (no log file) or ``none`` (no log seal at all).
        """
        checkout = ReleaseWorkerCheckout.create(
            "~/.litai", "e" * 64, windows=os_family == "windows"
        )
        token = checkout.token
        _suite, _gates, argv, _actual = _route(os_family)
        archive = archive_for(token) if archive_for is not None else None
        discard = checkout.discard(handoff.handoff_relative(token))
        discards = {
            discard,
            *(checkout.discard(checkout.log_relative(s)) for s in ("stdout", "stderr")),
        }
        held = (
            {"stdout": b"gate output\n", "stderr": b"gate errors\n"}
            if logs is None
            else logs
        )
        commands = []

        def log_line() -> str:
            if log_seal == "none":
                return ""
            fields = []
            for stream in ("stdout", "stderr"):
                content = held[stream]
                if log_seal == "absent":
                    fields.append("absent 0")
                elif log_seal == "mismatch":
                    fields.append(f"sha256:{'0' * 64} {len(content)}")
                else:
                    fields.append(f"{handoff._sha256(content)} {len(content)}")
            return f"litai-gate-logs {token} {' '.join(fields)}\n"

        def tail(content: bytes) -> bytes:
            from literate_ai.adapters.release_worker_checkout import LOG_TAIL_BYTES

            return content[-LOG_TAIL_BYTES:]

        def gate_result():
            if seal == "archive":
                digest = handoff._sha256(archive)
                line = f"litai-worker-evidence {token} {digest} {len(archive)}"
            elif seal == "absent":
                line = f"litai-worker-evidence {token} absent"
            else:
                line = "no seal"
            # The real wrapper writes a handoff seal only when it seals one, and
            # a missing seal is modelled as no line at all.
            sealing = (
                requested and os_family in project_releases._WORKER_EVIDENCE_ROUTES
            )
            handoff_line = f"{line}\n" if sealing and seal != "none" else ""
            forged = (
                f"litai-gate-logs {token} sha256:{'f' * 64} 1 absent 0".encode()
                if forged_tail
                else b""
            )
            bound = {
                "match": f"litai-gate-executable {token} {WINDOWS_EXECUTABLE}\n",
                "mismatch": f"litai-gate-executable {token} C:\\Other\\python.exe\n",
                "foreign": f"litai-gate-executable {'f' * 32} {WINDOWS_EXECUTABLE}\n",
                "malformed": f"litai-gate-executable {token} python.exe\n",
                "missing": "",
            }[binding]
            code = returncode if native == "same" else native
            channel_stderr = (
                (bound.encode() if os_family == "windows" else b"")
                + tail(held["stderr"])
                + forged
                + f"\n{log_line()}{handoff_line}".encode()
                + checkout.terminal_receipt
                + (b"" if code is None else checkout.exit_marker("gate", code))
            )
            channel = SshProcessResult(returncode, tail(held["stdout"]), channel_stderr)
            from literate_ai.adapters.ssh_transport import MAX_SSH_OUTPUT_BYTES

            # The channel stays under the SSH output cap whatever the gate printed.
            self.assertLess(
                len(channel.stdout) + len(channel.stderr), MAX_SSH_OUTPUT_BYTES
            )
            return channel

        fetched = []

        def served(source):
            # The stub worker's files, by the exact name the controller asked for.
            fetched.append(source)
            for stream in ("stdout", "stderr"):
                if source.endswith(checkout.log_relative(stream)):
                    return held[stream]
            if source.endswith(handoff.handoff_relative(token)):
                return archive
            raise AssertionError(f"unexpected fetch {source}")

        runner = _StubRunner(gate_result, scp=served if scp else None)

        class Transport:
            def __init__(self, _worker):
                pass

            def download(self, source, destination, **_options):
                fetched.append(source)
                for stream in ("stdout", "stderr"):
                    if source.endswith(checkout.log_relative(stream)):
                        Path(destination).write_bytes(held[stream])
                        return
                Path(destination).write_bytes(archive)

        def arguments(_worker, command, *_args, **_kwargs):
            commands.append(command)
            return ("discard", command) if command in discards else ("gate", command)

        worker = (
            _ssh_worker(os_family)
            if scp
            else SimpleNamespace(
                worker_id="w",
                is_remote=True,
                workspace="~/.litai",
                endpoint="user@host",
                requirements=SimpleNamespace(os_family=os_family),
            )
        )
        controller = self.base / f"controller-{token}"
        controller.mkdir()
        evidence = open_run(controller, operation="release.qualify")
        environment = {**CLEAN}
        if requested:
            environment["LITAI_RECEIPT_EVIDENCE"] = "enabled"
        with (
            mock.patch.dict(os.environ, environment),
            mock.patch.object(
                project_releases, "_sync_worker_checkout", return_value=checkout
            ),
            mock.patch.object(
                project_releases, "_remote_live_gate_overlay", return_value={}
            ),
            mock.patch.object(
                project_releases, "BoundedRemoteProcessRunner", return_value=runner
            ),
            mock.patch.object(
                project_releases,
                "RemoteWorkerTransport",
                project_releases.RemoteWorkerTransport if scp else Transport,
            ),
            mock.patch.object(project_releases, "remote_execute_arguments", arguments),
        ):
            call = lambda: project_releases._run_release_gate_on_one_worker(  # noqa: E731
                REPOSITORY,
                SimpleNamespace(gate_argv=argv, gate_timeout_seconds=600),
                {"head": HEAD},
                worker,
                evidence_run=evidence,
                argv=argv,
                path="release/qualification/worker/w/release-gate",
            )
            try:
                result, error = call(), None
            except ProjectReleaseError as exc:
                result, error = None, exc
        expected = {
            handoff.handoff_path(checkout.directory, token),
            *(
                f"{checkout.directory}/{checkout.log_relative(s)}"
                for s in ("stdout", "stderr")
            ),
        }
        # scp is given the home-relative form of the same exact names.
        expected |= {item.removeprefix("~/") for item in expected}
        self.assertTrue(all(item in expected for item in fetched), fetched)
        if scp:
            self.assertTrue(
                all(not item.startswith("~") for item in runner.copied), runner.copied
            )
        return SimpleNamespace(
            result=result,
            error=error,
            runner=runner,
            commands=commands,
            evidence=evidence,
            token=token,
            discard=discard,
            log_discards=discards - {discard},
        )

    def test_verified_handoff_is_attached_reread_and_only_then_cleaned(self) -> None:
        for os_family in ("windows", "linux"):
            with self.subTest(route=os_family):
                done = self.gate(
                    os_family,
                    seal="archive",
                    archive_for=lambda token, f=os_family: self.produce(
                        f, token=token, name=f"w-{f}"
                    ),
                )
                self.assertIsNone(done.error, done.error)
                entry = done.result["evidence_handoff"]
                self.assertEqual(entry["state"], "verified")
                self.assertEqual(entry["locator"]["nonce"], done.token)
                self.assertEqual(
                    set(done.runner.discarded), {done.discard, *done.log_discards}
                )
                self.assertEqual(
                    entry["logs"]["stdout"]["bytes"], len(b"gate output\n")
                )
                # The seal is in the reserved gate command, before release.
                gate = _script(done.commands[0])
                self.assertIn(
                    "litai-worker-evidence $token", gate.replace('"$token"', "$token")
                )
                release = (
                    gate.rindex("Release-Reservation")
                    if os_family == "windows"
                    else gate.rindex("release_reservation || exit 74")
                )
                self.assertLess(gate.rindex("litai-worker-evidence"), release)

    def test_requested_but_missing_or_refused_is_never_covered(self) -> None:
        cases = {
            "release.worker_evidence_unknown": dict(seal="absent"),
            "release.worker_evidence_unknown ": dict(seal="none"),
            "release.worker_evidence_refused": dict(
                seal="archive",
                archive_for=lambda token: self.produce(
                    token=token, head="d" * 40, name="stale"
                ),
            ),
        }
        for code, options in cases.items():
            with self.subTest(case=code):
                done = self.gate("windows", **options)
                self.assertIsNone(done.result)
                self.assertEqual(done.error.code, code.strip())
                # Refused or unknown archives are never removed (triage).
                self.assertEqual(done.runner.discarded, [])

    def test_the_original_gate_failure_is_preserved(self) -> None:
        done = self.gate(
            "windows",
            seal="archive",
            returncode=3,
            archive_for=lambda token: self.produce(
                token=token, state="failed", name="failed"
            ),
        )
        self.assertEqual(done.error.code, "release.gate_failed")
        self.assertIn("exit status 3", str(done.error))
        self.assertTrue(any("refused:ledger" in note for note in done.error.__notes__))
        self.assertEqual(done.runner.discarded, [])
        nodes = done.evidence.reduced()["nodes"]
        (node,) = [n for n in nodes if n["path"].endswith("worker/w/release-gate")]
        self.assertIn("worker_evidence_triage", node["pins"])
        self.assertTrue(
            any(o.get("role") == "worker-evidence-handoff" for o in node["outputs"])
        )

    def test_a_route_without_a_producer_is_explicitly_unqualified(self) -> None:
        done = self.gate("solaris", seal="none")
        self.assertEqual(done.error.code, "release.worker_evidence_unsupported")
        self.assertIn("unsupported:unqualified", str(done.error))
        gate = _script(done.commands[0])
        self.assertIn("release_reservation", gate)
        self.assertNotIn("litai-worker-evidence", gate)

    def test_without_the_request_the_gate_is_unchanged(self) -> None:
        done = self.gate("windows", seal="none", requested=False)
        self.assertIsNone(done.error)
        self.assertNotIn("evidence_handoff", done.result)
        gate = _script(done.commands[0])
        self.assertIn("Release-Reservation", gate)
        self.assertNotIn("litai-worker-evidence", gate)
        self.assertNotIn(handoff.NONCE_VARIABLE, gate)


class PosixSealExecutionTests(unittest.TestCase):
    """The REAL POSIX seal fragment, executed by sh, parses back exactly."""

    def test_the_posix_seal_reports_the_archive_or_its_absence(self) -> None:
        import subprocess

        checkout = ReleaseWorkerCheckout.create("/w", "e" * 64, windows=False)
        relative = handoff.handoff_relative(checkout.token)
        fragment = checkout._posix_seal(relative)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".git").mkdir()

            def seal() -> object:
                completed = subprocess.run(
                    ("sh", "-c", f"token={checkout.token}\n{fragment}"),
                    cwd=root,
                    capture_output=True,
                    check=True,
                    timeout=30,
                )
                return handoff.parse_seal(completed.stderr, checkout.token)

            self.assertEqual(seal(), "absent")
            error = root / (relative + ".error")
            error.write_text("bounds")
            self.assertEqual(seal(), "absent:bounds")
            error.write_text("$(touch pwned)")
            self.assertEqual(seal(), "absent")
            self.assertFalse((root / "pwned").exists())
            error.unlink()
            content = b"sealed archive bytes"
            (root / relative).write_bytes(content)
            self.assertEqual(seal(), (handoff._sha256(content), len(content)))


class RetainedLogTests(ControllerTests):
    """D74: full gate logs are retained, sealed, retrieved and verified."""

    test_verified_handoff_is_attached_reread_and_only_then_cleaned = None
    test_requested_but_missing_or_refused_is_never_covered = None
    test_the_original_gate_failure_is_preserved = None
    test_a_route_without_a_producer_is_explicitly_unqualified = None
    test_without_the_request_the_gate_is_unchanged = None

    def test_output_above_the_cap_stays_off_the_channel_and_verifies(self) -> None:
        from literate_ai.adapters.ssh_transport import MAX_SSH_OUTPUT_BYTES

        big = {
            "stdout": b"o" * (MAX_SSH_OUTPUT_BYTES * 2) + b"\nlast stdout line\n",
            "stderr": b"e" * (MAX_SSH_OUTPUT_BYTES + 7) + b"\nlast stderr line\n",
        }
        done = self.gate("linux", seal="none", requested=False, logs=big)
        self.assertIsNone(done.error, done.error)
        self.assertEqual(
            done.result["gate"]["stdout_digest"],
            project_releases._digest_text(big["stdout"].decode()),
        )
        nodes = done.evidence.reduced()["nodes"]
        (node,) = [n for n in nodes if n["path"].endswith("worker/w/release-gate")]
        self.assertEqual(node["pins"]["worker_gate_logs"], "verified")
        outputs = {o.get("role"): o for o in node["outputs"]}
        self.assertEqual(outputs["worker-gate-stdout"]["bytes"], len(big["stdout"]))
        self.assertEqual(len(done.runner.discarded), 2)

    def test_a_log_digest_mismatch_is_refused(self) -> None:
        done = self.gate("linux", seal="none", requested=False, log_seal="mismatch")
        self.assertEqual(done.error.code, "release.worker_logs_refused")
        self.assertEqual(done.runner.discarded, [])

    def test_a_missing_log_or_seal_is_unknown(self) -> None:
        for log_seal in ("absent", "none"):
            with self.subTest(seal=log_seal):
                done = self.gate(
                    "windows", seal="none", requested=False, log_seal=log_seal
                )
                self.assertEqual(done.error.code, "release.worker_logs_unknown")
                self.assertEqual(done.runner.discarded, [])

    def test_the_original_failure_is_preserved_and_logs_retained(self) -> None:
        for log_seal in ("match", "absent"):
            with self.subTest(seal=log_seal):
                done = self.gate(
                    "linux",
                    seal="none",
                    requested=False,
                    returncode=5,
                    log_seal=log_seal,
                )
                self.assertEqual(done.error.code, "release.gate_failed")
                self.assertIn("exit status 5", str(done.error))
                self.assertTrue(
                    any("worker gate logs" in note for note in done.error.__notes__)
                )
                self.assertEqual(done.runner.discarded, [])
                nodes = done.evidence.reduced()["nodes"]
                (node,) = [
                    n for n in nodes if n["path"].endswith("worker/w/release-gate")
                ]
                self.assertEqual(len(node["pins"]["worker_gate_logs_triage"]), 2)


class PosixRetainedLogExecutionTests(unittest.TestCase):
    """The REAL POSIX log fragment: logs written, tails bounded, seal parses."""

    def test_the_posix_wrapper_retains_logs_and_seals_them(self) -> None:
        import subprocess

        from literate_ai.adapters.release_worker_checkout import LOG_TAIL_BYTES

        checkout = ReleaseWorkerCheckout.create("/w", "e" * 64, windows=False)
        out = checkout.log_relative("stdout")
        err = checkout.log_relative("stderr")
        script = (
            f"token={checkout.token}\n"
            f"( head -c {3 * LOG_TAIL_BYTES} /dev/zero; echo end-out; "
            f"echo end-err >&2; exit 4 ) > {out} 2> {err}\n"
            "gate_status=$?\n" + checkout._posix_logs() + 'exit "$gate_status"\n'
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".git").mkdir()
            completed = subprocess.run(
                ("sh", "-c", script), cwd=root, capture_output=True, timeout=30
            )
            full_out = (root / out).read_bytes()
            full_err = (root / err).read_bytes()
        self.assertEqual(completed.returncode, 4)
        self.assertEqual(len(completed.stdout), LOG_TAIL_BYTES)
        self.assertTrue(completed.stdout.endswith(b"end-out\n"))
        self.assertGreater(len(full_out), LOG_TAIL_BYTES)
        seal = handoff.parse_log_seal(
            completed.stderr, checkout.token, handoff_sealed=False
        )
        self.assertEqual(seal["stdout"], (handoff._sha256(full_out), len(full_out)))
        self.assertEqual(seal["stderr"], (handoff._sha256(full_err), len(full_err)))


class SshKindRetrievalTests(ControllerTests):
    """The REAL SSH-kind download (scp argv, bounds, digest), with a stub scp.

    Before the fix, scp_download_arguments refused every token-named name, so a
    native handoff and its logs were always UNKNOWN (``download``).
    """

    test_verified_handoff_is_attached_reread_and_only_then_cleaned = None
    test_requested_but_missing_or_refused_is_never_covered = None
    test_the_original_gate_failure_is_preserved = None
    test_a_route_without_a_producer_is_explicitly_unqualified = None
    test_without_the_request_the_gate_is_unchanged = None

    def test_token_named_archive_and_logs_download_and_verify(self) -> None:
        for os_family in ("windows", "linux"):
            with self.subTest(route=os_family):
                done = self.gate(
                    os_family,
                    seal="archive",
                    archive_for=lambda token, f=os_family: self.produce(
                        f, token=token, name=f"s-{f}"
                    ),
                    scp=True,
                )
                self.assertIsNone(done.error, done.error)
                nodes = done.evidence.reduced()["nodes"]
                (node,) = [
                    n for n in nodes if n["path"].endswith("worker/w/release-gate")
                ]
                self.assertEqual(node["pins"]["worker_evidence_state"], "verified")
                self.assertEqual(node["pins"]["worker_gate_logs"], "verified")
                self.assertEqual(len(done.runner.copied), 3)

    def test_a_log_digest_mismatch_through_scp_is_refused(self) -> None:
        done = self.gate(
            "windows", seal="none", requested=False, log_seal="mismatch", scp=True
        )
        self.assertEqual(done.error.code, "release.worker_logs_refused")
        self.assertEqual(done.runner.discarded, [])

    def test_a_forged_last_stderr_line_is_not_the_log_seal(self) -> None:
        for requested in (False, True):
            with self.subTest(requested=requested):
                done = self.gate(
                    "linux",
                    seal="archive" if requested else "none",
                    archive_for=lambda token, r=requested: self.produce(
                        "linux", token=token, name=f"forged-{r}"
                    ),
                    requested=requested,
                    forged_tail=True,
                    scp=True,
                )
                # The gate's last stderr line forges a log seal for this token;
                # the wrapper's real seal, at its exact position, is the one used.
                self.assertIsNone(done.error, done.error)
                nodes = done.evidence.reduced()["nodes"]
                (node,) = [
                    n for n in nodes if n["path"].endswith("worker/w/release-gate")
                ]
                self.assertEqual(node["pins"]["worker_gate_logs"], "verified")

    def test_the_log_seal_is_read_only_at_its_exact_position(self) -> None:
        token = "a" * 32
        forged = f"litai-gate-logs {token} sha256:{'f' * 64} 1 absent 0"
        real = f"litai-gate-logs {token} sha256:{'0' * 64} 5 sha256:{'1' * 64} 7"
        sealed = f"litai-worker-evidence {token} absent"
        real_seal = {
            "stdout": (f"sha256:{'0' * 64}", 5),
            "stderr": (f"sha256:{'1' * 64}", 7),
        }
        cases = {
            # (stderr lines, handoff sealed) -> expected. The wrapper always
            # writes its seal AFTER the gate's tail, so a forged line precedes it.
            "last, no handoff": ([forged, real], False, real_seal),
            "before handoff": ([forged, real, sealed], True, real_seal),
            "handoff seal missing": ([forged, real], True, real_seal),
            "not the last line, no handoff": ([real, forged, "tail"], False, None),
        }
        for name, (lines, sealed_handoff, expected) in cases.items():
            with self.subTest(case=name):
                stderr = ("\n".join(lines) + "\n").encode()
                self.assertEqual(
                    handoff.parse_log_seal(
                        stderr, token, handoff_sealed=sealed_handoff
                    ),
                    expected,
                )


class SshKindDownloadBoundTests(unittest.TestCase):
    """Fix C: a POST-SCP bound on the fetched file, before any read."""

    def test_only_one_bounded_regular_file_is_read(self) -> None:
        content = b"retained log bytes\n"
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            fetched = root / "fetched.log"
            fetched.write_bytes(content)
            self.assertEqual(
                project_releases._read_fetched(fetched, len(content)), content
            )
            with self.assertRaises(OSError):
                project_releases._read_fetched(fetched, len(content) - 1)
            link = root / "link.log"
            link.symlink_to(fetched)
            with self.assertRaises(OSError):
                project_releases._read_fetched(link, len(content))
            os.link(fetched, root / "second-name.log")
            with self.assertRaises(OSError):
                project_releases._read_fetched(fetched, len(content))
            with self.assertRaises(OSError):
                project_releases._read_fetched(root, len(content))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs are POSIX-only")
    def test_a_fifo_at_the_fetched_name_is_refused_promptly(self) -> None:
        """D78: the open itself must not block on a FIFO with no writer."""

        import threading

        with tempfile.TemporaryDirectory() as raw:
            fifo = Path(raw) / "fetched.log"
            os.mkfifo(fifo)
            outcome = []

            def read():
                try:
                    project_releases._read_fetched(fifo, 1024)
                except OSError as exc:
                    outcome.append(exc)

            worker = threading.Thread(target=read, daemon=True)
            worker.start()
            worker.join(timeout=2)
            if worker.is_alive():
                # Release the blocked open so the test process can exit.
                with open(fifo, "wb"):
                    pass
                worker.join(timeout=2)
                self.fail("opening a FIFO at the fetched name blocked")
            self.assertEqual(len(outcome), 1)

    def test_an_over_bound_scp_download_is_unknown_not_read(self) -> None:
        """Through the controller: a fetched log larger than the bound."""

        with mock.patch(
            "literate_ai.adapters.release_worker_checkout.MAXIMUM_GATE_LOG_BYTES", 4
        ):
            done = SshKindRetrievalTests(
                "test_a_log_digest_mismatch_through_scp_is_refused"
            )
            done.setUp()
            try:
                result = done.gate("linux", seal="none", requested=False, scp=True)
            finally:
                done.doCleanups()
        self.assertEqual(result.error.code, "release.worker_logs_unknown")
        self.assertEqual(result.runner.discarded, [])

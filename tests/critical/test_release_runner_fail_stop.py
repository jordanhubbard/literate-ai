"""D79: a refused (or failed, hung, crashed) admission fail-stops the whole mint.

A fake runner models the actual StepsRunner behaviour (runner v2.338.2): the
job-started hook runs as the first pre-job step; a failing hook marks the job
failed and every later step's condition is still evaluated, so an
``if: always()`` step runs. The fake runner also starts a child and a sibling
that ignore SIGTERM. The REAL launcher (real ``killpg``/reap), the REAL root hook
wrapper and the REAL admission hook (refusing an invalid minted record, no
network) are used; the fake runner is the only stand-in. Nothing is registered.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import literate_ai
from literate_ai.adapters import release_runner_channel as channel
from literate_ai.adapters.release_runner_launcher import (
    STOPPED,
    read_stopped,
    request_stop,
    run_runner,
)
from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)

ROOT = Path(__file__).resolve().parents[2]
PACKAGE_ROOT = Path(literate_ai.__file__).resolve().parents[1]
MINT = "litai-e4-901-linux-0123456789abcdef"
FAKE_RUNNER = """
import signal, subprocess, sys, time
from pathlib import Path

steps_dir, pids = Path(sys.argv[1]), Path(sys.argv[2])
hook = sys.argv[3:]
ignore = (
    "import signal, subprocess, sys, time; "
    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    "sibling = subprocess.Popen([sys.executable, '-c', 'import signal, time; "
    "signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(600)']); "
    "open(sys.argv[1], 'w').write(str(sibling.pid)); time.sleep(600)"
)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, "-c", ignore, str(pids) + ".sibling"])
pids.write_text(str(child.pid))
while not Path(str(pids) + ".sibling").exists():
    time.sleep(0.02)
if hook:
    # Pre-job step: the job-started hook (JobExtension inserts it first).
    failed = subprocess.call(hook) != 0
    # StepsRunner: later conditions are still evaluated after a failed step.
    for name, condition in (("build", "success()"), ("cleanup", "always()")):
        if condition == "always()" or not failed:
            (steps_dir / name).write_text("ran")
"""


def _state(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(") ")[-1].split()[0]
    except OSError:
        return None


def _alive(pid: int) -> bool:
    state = _state(pid)
    return state is not None and state != "Z"


def _group_members(group: int) -> list[int]:
    members = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            fields = (entry / "stat").read_text().split(") ")[-1].split()
        except OSError:
            continue
        if int(fields[2]) == group and fields[0] != "Z":
            members.append(int(entry.name))
    return members


@unittest.skipUnless(sys.platform.startswith("linux"), "POSIX groups and /proc")
class FailStopTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.requests, self.acks = self.channel("mint")
        self.steps = self.base / "steps"
        self.steps.mkdir()
        self.pids = self.base / "pids"
        (self.base / "runner.py").write_text(FAKE_RUNNER)
        self.environment = {
            **os.environ,
            # The hook runs the SAME literate_ai package this test imported.
            "PYTHONPATH": os.pathsep.join([str(PACKAGE_ROOT), str(ROOT)]),
        }

    def channel(self, name):
        requests, acks = self.base / f"{name}-requests", self.base / f"{name}-acks"
        requests.mkdir(mode=0o700)
        acks.mkdir()
        os.chmod(acks, 0o755)
        return requests, acks

    def admission(self, record):
        return [
            sys.executable,
            "-m",
            "literate_ai.adapters.release_runner_admission",
            "--minted",
            str(record),
            "--request-dir",
            str(self.requests),
            "--ack-dir",
            str(self.acks),
        ]

    def wrapped(self, command, timeout=60):
        return [
            sys.executable,
            "-I",
            channel.__file__,
            "hook",
            "--request-dir",
            str(self.requests),
            "--ack-dir",
            str(self.acks),
            "--timeout",
            str(timeout),
            "--",
            *command,
        ]

    def runner(self, hook, **options):
        return run_runner(
            [
                sys.executable,
                str(self.base / "runner.py"),
                str(self.steps),
                str(self.pids),
                *hook,
            ],
            request_dir=self.requests,
            ack_dir=self.acks,
            mint_id=MINT,
            environment=self.environment,
            **options,
        )

    def assert_tree_gone(self, outcome):
        self.assertTrue(outcome["drained"])
        with self.assertRaises(ProcessLookupError):
            os.killpg(outcome["tree"], 0)
        self.assertEqual(_group_members(outcome["tree"]), [])
        for path in (self.pids, Path(f"{self.pids}.sibling")):
            self.assertFalse(_alive(int(path.read_text())), path.name)

    def refused_record(self):
        record = self.base / "minted.json"
        record.write_text("{}")  # refused: not a minted-runner record
        return record

    def test_a_refusing_hook_stops_exactly_its_mint_before_any_always_step(self):
        other_requests, other_acks = self.channel("other")
        other = {}
        survivor = threading.Thread(
            target=lambda: other.update(
                run_runner(
                    [sys.executable, "-c", "import time; time.sleep(600)"],
                    request_dir=other_requests,
                    ack_dir=other_acks,
                    mint_id="litai-e4-902-linux-fedcba9876543210",
                )
            )
        )
        survivor.daemon = True
        survivor.start()

        def stop_survivor():
            # Never leave the other mint running, whatever this test's outcome.
            if survivor.is_alive():
                request_stop(other_requests, mint_id="x", reason="test cleanup")
                survivor.join(timeout=30)

        self.addCleanup(stop_survivor)
        outcome = self.runner(self.wrapped(self.admission(self.refused_record())))
        self.assertEqual(sorted(p.name for p in self.steps.iterdir()), [])
        self.assertEqual(outcome["state"], "stopped")
        self.assert_tree_gone(outcome)
        acknowledgement = read_stopped(self.acks, mint_id=MINT)
        self.assertEqual(acknowledgement["tree"], outcome["tree"])
        self.assertIn("admission refused", acknowledgement["reason"])
        # Exactly the refused mint: the other mint's runner is untouched.
        self.assertTrue(survivor.is_alive())
        self.assertIsNone(
            read_stopped(other_acks, mint_id="litai-e4-902-linux-fedcba9876543210")
        )
        request_stop(other_requests, mint_id="x", reason="test cleanup")
        survivor.join(timeout=30)
        self.assertEqual(other["state"], "stopped")

    def test_a_hook_outside_the_tree_returns_only_after_the_acknowledgement(self):
        done = self.base / "hook-returned"
        escaped = (
            "import os, subprocess, sys; from pathlib import Path; os.setsid(); "
            "status = subprocess.call(sys.argv[2:]); "
            "Path(sys.argv[1]).write_text(str(status))"
        )
        hook = [
            sys.executable,
            "-c",
            escaped,
            str(done),
            *self.admission(self.refused_record()),
        ]
        outcome = self.runner(hook)
        self.assertEqual(outcome["state"], "stopped")
        self.assertEqual(sorted(p.name for p in self.steps.iterdir()), [])
        self.assert_tree_gone(outcome)
        deadline = time.monotonic() + 30
        while not done.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(done.read_text(), "1")

    def test_a_crashing_or_hanging_admission_still_stops_the_mint(self):
        for name, command, timeout in (
            ("crash", [sys.executable, "-c", "raise SystemExit(3)"], 60),
            (
                "import failure",
                [sys.executable, "-m", "literate_ai_missing_module"],
                60,
            ),
            ("hang", [sys.executable, "-c", "import time; time.sleep(600)"], 1),
        ):
            with self.subTest(name):
                for directory in (self.requests, self.acks, self.steps):
                    for item in directory.iterdir():
                        item.unlink()
                outcome = self.runner(self.wrapped(command, timeout=timeout))
                self.assertEqual(outcome["state"], "stopped")
                self.assertEqual(sorted(p.name for p in self.steps.iterdir()), [])
                self.assert_tree_gone(outcome)

    def test_a_leader_exit_still_drains_the_whole_tree(self):
        # Codex counter: the runner leader exits 0 while a TERM-ignoring child
        # and sibling of its group are still alive.
        outcome = self.runner([])
        self.assertEqual((outcome["state"], outcome["returncode"]), ("exited", 0))
        self.assert_tree_gone(outcome)

    def test_a_hook_that_never_admits_is_stopped_at_the_admission_deadline(self):
        hook = [sys.executable, "-c", "import time; time.sleep(600)"]
        outcome = self.runner(hook, admission_deadline_seconds=1.0)
        self.assertEqual(outcome["state"], "admission_timeout")
        self.assertEqual(sorted(p.name for p in self.steps.iterdir()), [])
        self.assert_tree_gone(outcome)

    def test_an_admitting_hook_lets_the_job_run(self):
        outcome = self.runner([sys.executable, "-c", "raise SystemExit(0)"])
        self.assertEqual(outcome["state"], "exited")
        self.assertEqual(
            sorted(p.name for p in self.steps.iterdir()), ["build", "cleanup"]
        )
        self.assert_tree_gone(outcome)
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))


@unittest.skipUnless(os.name == "posix", "POSIX custody")
class ChannelCustodyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.requests = self.base / "requests"
        self.requests.mkdir(mode=0o700)
        self.acks = self.base / "acks"
        self.acks.mkdir()
        os.chmod(self.acks, 0o755)

    def refused(self, **options):
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            run_runner(
                [sys.executable, "-c", "pass"],
                **{
                    "request_dir": self.requests,
                    "ack_dir": self.acks,
                    "mint_id": MINT,
                    **options,
                },
            )
        self.assertEqual(caught.exception.code, "runner.launcher_invalid")

    def test_the_launcher_refuses_a_shared_or_writable_ack_directory(self):
        self.refused(request_dir=self.acks)
        os.chmod(self.acks, 0o775)
        self.refused()
        os.chmod(self.acks, 0o755)
        (self.acks / STOPPED).write_text("{}")
        self.refused()

    def test_only_an_exact_custodian_acknowledgement_counts(self):
        def acknowledge(**fields):
            for item in self.acks.iterdir():
                item.unlink()
            value = {"schema": channel.STOP_SCHEMA, "kind": "stopped", "mint_id": MINT}
            channel.write_exclusive(self.acks, STOPPED, {**value, **fields}, 0o644)

        acknowledge()
        self.assertIsNotNone(read_stopped(self.acks, mint_id=MINT))
        acknowledge(mint_id="litai-e4-1-linux-ffffffffffffffff")
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))
        acknowledge(kind="request")
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))
        acknowledge()
        os.chmod(self.acks / STOPPED, 0o666)
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))
        os.chmod(self.acks / STOPPED, 0o644)
        os.chmod(self.acks, 0o775)  # a job-writable directory proves nothing
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))
        os.chmod(self.acks, 0o755)
        (self.acks / STOPPED).unlink()
        elsewhere = self.base / "forged.json"
        elsewhere.write_text(
            json.dumps(
                {"schema": channel.STOP_SCHEMA, "kind": "stopped", "mint_id": MINT}
            )
        )
        (self.acks / STOPPED).symlink_to(elsewhere)
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))
        (self.acks / STOPPED).unlink()
        os.mkfifo(self.acks / STOPPED)
        self.assertIsNone(read_stopped(self.acks, mint_id=MINT))  # never blocks

    def test_writes_never_follow_a_planted_link(self):
        target = self.base / "victim"
        target.write_text("intact")
        (self.acks / STOPPED).symlink_to(target)
        channel.write_exclusive(
            self.acks, STOPPED, {"schema": channel.STOP_SCHEMA}, 0o644
        )
        self.assertEqual(target.read_text(), "intact")
        self.assertFalse((self.acks / STOPPED).is_symlink())


USERNS_GUARD = r"""
import json, os, subprocess, sys
sys.path[:0] = [sys.argv[1]]
from literate_ai.adapters import release_runner_channel as launcher
base = sys.argv[2]
acks, requests = os.path.join(base, "acks"), os.path.join(base, "requests")
os.mkdir(acks, 0o755); os.chmod(acks, 0o755)
os.mkdir(requests, 0o700); os.chown(requests, 1, 1)
os.chmod(base, 0o755)
launcher.write_exclusive(acks, launcher.STOPPED, {"schema": launcher.STOP_SCHEMA,
    "kind": "stopped", "mint_id": "m"}, 0o644)
job = r'''
import os, json, sys
acks, requests = sys.argv[1], sys.argv[2]
results = {}
def attempt(name, action):
    try:
        action(); results[name] = "allowed"
    except PermissionError:
        results[name] = "denied"
attempt("forge", lambda: open(os.path.join(acks, "forged.json"), "x").write("{}"))
ack = os.path.join(acks, "stopped.json")
attempt("replace", lambda: os.replace(os.path.join(requests, "x"), ack))
attempt("unlink", lambda: os.unlink(os.path.join(acks, "stopped.json")))
attempt("overwrite", lambda: open(ack, "w").write("{}"))
request = os.path.join(requests, "stop-request.json")
attempt("request", lambda: open(request, "x").write("{}"))
print(json.dumps(results))
'''
staged = os.path.join(requests, "x")
open(staged, "w").write("{}"); os.chown(staged, 1, 1)
# The second uid cannot reach a private interpreter; it runs the system one.
done = subprocess.run(["setpriv", "--reuid=1", "--regid=1", "--clear-groups",
    sys.argv[3], "-I", "-c", job, acks, requests], capture_output=True, text=True)
print(done.stdout.strip() or done.stderr.strip())
import shutil
shutil.rmtree(requests)  # uid-1 entries; removable by the namespace root
shutil.rmtree(acks)
"""


@unittest.skipUnless(
    sys.platform.startswith("linux")
    and shutil.which("unshare")
    and shutil.which("setpriv"),
    "needs Linux user namespaces",
)
class PerUidCustodyTests(unittest.TestCase):
    """A real second uid (user namespace): the job uid cannot forge the ACK."""

    def test_the_job_uid_cannot_forge_replace_or_remove_the_acknowledgement(self):
        # The second uid must be able to traverse to the fixture, so it lives
        # in a world-traversable tmpfs (a few bytes), not under a private home.
        shared = Path("/dev/shm") if Path("/dev/shm").is_dir() else Path("/tmp")
        with tempfile.TemporaryDirectory(dir=shared) as temporary:
            os.chmod(temporary, 0o755)
            done = subprocess.run(
                [
                    "unshare",
                    "--user",
                    "--map-auto",
                    "--map-root-user",
                    sys.executable,
                    "-c",
                    USERNS_GUARD,
                    str(PACKAGE_ROOT),
                    temporary,
                    shutil.which("python3", path="/usr/bin:/bin") or sys.executable,
                ],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if done.returncode != 0 and "unshare" in done.stderr:
                self.skipTest(f"user namespaces unavailable: {done.stderr.strip()}")
            results = json.loads(done.stdout.strip().splitlines()[-1])
            self.assertEqual(
                results,
                {
                    "forge": "denied",
                    "replace": "denied",
                    "unlink": "denied",
                    "overwrite": "denied",
                    "request": "allowed",
                },
            )


class NtCustodyPolicyTests(unittest.TestCase):
    """The NT DACL policy and Job-first start, exercised as pure logic here.

    The native proof (real DACLs, a real suspended runner in a real Job) runs
    once on the Windows host after the combined D79 source.
    """

    CUSTODIAN = "S-1-5-21-1-2-3-1001"
    JOB = "S-1-5-21-9-9-9-1002"

    def test_only_system_administrators_and_the_expected_custodian(self):
        custody = [
            (0, 0x001F01FF, self.CUSTODIAN),
            (0, 0x001F01FF, "S-1-5-18"),
            (0, 0x001F01FF, "S-1-5-32-544"),
            (0, 0x00120089, "S-1-5-32-545"),  # Users: read and execute only
            (1, 0x001F01FF, "S-1-1-0"),  # a DENY ace never grants
        ]

        def check(owner, aces, custodian=self.CUSTODIAN):
            return channel.nt_untrusted_writers(owner, aces, custodian_sid=custodian)

        # The actual custodian directory is accepted.
        self.assertEqual(check(self.CUSTODIAN, custody), [])
        self.assertEqual(check("S-1-5-18", custody[1:]), [])
        for mask in (0x2, 0x4, 0x40, 0x10000, 0x40000, 0x40000000, 0x10000000):
            with self.subTest(mask=hex(mask)):
                self.assertEqual(
                    check(self.CUSTODIAN, [*custody, (0, mask, self.JOB)]), [self.JOB]
                )
        # A job-owned fake ACK directory: its owner is not trusted for owning it.
        fake = [(0, 0x001F01FF, self.JOB)]
        self.assertEqual(check(self.JOB, fake), sorted([f"owner {self.JOB}", self.JOB]))
        # No custodian SID in the profile: only SYSTEM/Administrators.
        self.assertEqual(
            check(self.CUSTODIAN, custody, None),
            sorted([f"owner {self.CUSTODIAN}", self.CUSTODIAN]),
        )
        self.assertEqual(check(self.CUSTODIAN, None), ["<NULL DACL>"])
        self.assertEqual(
            check(self.CUSTODIAN, [(5, 0x2, "<unparsed ACE>")]), ["<unparsed ACE>"]
        )

    def test_a_job_writable_ancestor_rejects_the_ack_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            acks = Path(temporary) / "acks"
            acks.mkdir()
            good = (self.CUSTODIAN, [(0, 0x1F01FF, self.CUSTODIAN)])
            weak = (self.CUSTODIAN, [(0, 0x1F01FF, self.CUSTODIAN), (0, 0x2, self.JOB)])

            def security(path, parent=good):
                return parent if os.path.abspath(path) == temporary else good

            channel.require_ack_directory(
                acks, security=security, custodian_sid=self.CUSTODIAN
            )
            with self.assertRaises(channel.ChannelError):
                channel.require_ack_directory(
                    acks,
                    security=lambda path: security(path, weak),
                    custodian_sid=self.CUSTODIAN,
                )

    def test_custody_uses_the_dacl_reader_and_refuses_reparse_or_wrong_type(self):
        with tempfile.TemporaryDirectory() as temporary:
            sid = self.CUSTODIAN
            custody = {"custodian_sid": sid}

            def good(_path):
                return sid, [(0, 0x1F01FF, sid)]

            def bad(_path):
                return sid, [(0, 0x2, "S-1-1-0")]

            channel.require_custodian_path(
                temporary, directory=True, security=good, **custody
            )
            for path, directory, security in (
                (temporary, True, bad),
                (temporary, False, good),
            ):
                with self.assertRaises(channel.ChannelError):
                    channel.require_custodian_path(
                        path, directory=directory, security=security, **custody
                    )
            link = Path(temporary) / "link"
            target = Path(temporary) / "target"
            target.mkdir()
            if os.name == "nt":
                # A junction needs no privilege (no symlink right, no
                # Developer Mode) and is the reparse point a job can plant.
                from tests.support.fixtures_test_component_resolution_audit_store import (  # noqa: E501
                    create_windows_junction,
                )

                create_windows_junction(link, target)
            else:
                link.symlink_to(target)
            with self.assertRaises(channel.ChannelError):
                channel.require_custodian_path(
                    link, directory=True, security=good, **custody
                )

    def test_the_runner_joins_the_job_before_it_may_run(self):
        from literate_ai.adapters.release_runner_launcher import start_in_job

        class Process:
            pid = 4242

            def __init__(self):
                self.events = []

            def kill(self):
                self.events.append("kill")

            def wait(self, timeout=None):
                self.events.append("wait")

        class Job:
            def __init__(self, assign):
                self.result, self.events = assign, []

            def assign(self, pid):
                self.events.append(("assign", pid))
                return self.result

            def terminate(self):
                self.events.append("terminate")
                return True

        process, job, resumed = Process(), Job(True), []
        start_in_job(process, job, lambda p: resumed.append(p) or True)
        self.assertEqual(
            (job.events, resumed, process.events), ([("assign", 4242)], [process], [])
        )
        for job, resume, expected in (
            (None, None, ["kill", "wait"]),
            (Job(False), None, ["kill", "wait"]),
            (Job(True), lambda p: False, ["wait"]),
        ):
            process, resumed = Process(), []
            with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                start_in_job(
                    process,
                    job,
                    resume or (lambda p, seen=resumed: seen.append(p) or True),
                )
            self.assertEqual(caught.exception.code, "runner.launcher_unsupported")
            self.assertEqual((process.events, resumed), (expected, []))


if __name__ == "__main__":
    unittest.main()

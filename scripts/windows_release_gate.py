#!/usr/bin/env python3
"""Run the Windows release gate natively, without make or a POSIX shell.

`make release-check` needs a POSIX shell, which Windows workers do not have. This
gate runs exactly the steps hosted CI runs for Windows (the `windows-gates` and
`windows-tests` jobs in `.github/workflows/ci.yml`), so a Windows worker can
provide the same platform evidence. It installs into an isolated virtual
environment under `_build/` and never installs system tools: a missing tool is a
preflight failure naming what the worker operator must provide.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPORARY = ROOT.with_name(ROOT.name + ".tmp")
STEPS = (
    "preflight",
    "environment",
    "compile",
    "lint",
    "openspec",
    "wheel",
    "tests",
    "installed-e2e",
)
_COMPILED = (
    "tests/conformance/support/sample_runner.py",
    "scripts/run_samples.py",
    "tests/conformance/support/self_hosting_proof.py",
    "scripts/run_source_to_specification_fixtures.py",
)
_TEST_ROOTS = ("tests/e2e", "tests/smoke", "tests/critical", "tests/conformance")
_ADMITTED_RECEIVER_TEST = (
    "tests/smoke/test_remote_standard_toolchains.py::RemoteStandardToolchainTests::"
    "test_actual_admitted_receiver_supplies_discovery_and_live_profile_guard"
)


class GateFailure(RuntimeError):
    pass


class GateUnknown(GateFailure):
    """The step's evidence is incomplete: never a pass (and never a failure).

    A pytest step that exited 0 but left no complete JUnit report is UNKNOWN:
    it stops the gate like a failure, and its E4 node ends ``unavailable``.
    """


_PROFILE_PYTEST = "scripts/profile_pytest.py"
_FAILURE_LOG = "--failure-log="
# Facts of every pytest step evaluated during the current E4 gate.
_PYTEST_FACTS: list[dict[str, object]] = []


# The reviewed E4 gate sequence (literate_ai.application.receipt_evidence_steps
# WINDOWS_RELEASE_GATES); the admitted wheel and test ladder run in parallel, so
# they are one gate.
E4_GATES = (
    "preflight",
    "environment",
    "compile",
    "lint",
    "openspec",
    "wheel-and-tests",
    "installed-e2e",
)


class _Evidence:
    """E4 gate nodes, recorded only when receipt evidence is enabled.

    Each gate is one ``release/gate/windows-release-gate/<gate>`` node pinned to
    the head's gate pin; a failing gate fails its node and the run. Without the
    flag nothing is recorded and the gate behaves exactly as before.
    """

    def __init__(self) -> None:
        self.run = None
        self.pins: dict[str, str] = {}
        if os.environ.get("LITAI_RECEIPT_EVIDENCE") != "enabled":
            return
        sys.path.insert(0, str(ROOT / "src"))
        from literate_ai.application.receipt_evidence_steps import (
            WINDOWS_GATE_SUITE,
            WINDOWS_RELEASE_GATES,
        )
        from literate_ai.evidence_ledger import open_run
        from literate_ai.test_checkpointing import _resolve_gate_pins

        if tuple(WINDOWS_RELEASE_GATES) != E4_GATES:
            raise GateFailure("the reviewed Windows gate sequence changed")
        self.suite = WINDOWS_GATE_SUITE
        self.pins = {
            gate: pin.identity.uri
            for gate, pin in _resolve_gate_pins(ROOT, self.suite, E4_GATES).items()
        }
        self.run = open_run(ROOT, operation="windows-release-gate")

    def gate(self, name: str):
        from contextlib import contextmanager, nullcontext

        if self.run is None:
            return nullcontext()

        @contextmanager
        def recorded():
            _PYTEST_FACTS.clear()
            with self.run.node(
                f"release/gate/{self.suite}/{name}",
                operation="release.gate.checkpoint",
                pins={"gate": name, "pin": self.pins[name]},
            ) as node:

                def record_facts():
                    # W3: JUnit completeness is a second fact beside the
                    # outcome; the flushed failure log travels with the node.
                    # Recorded BEFORE the node is finalized.
                    for fact in _PYTEST_FACTS:
                        node.add_pins(
                            **{
                                f"junit_state:{fact['name']}": fact["junit_state"],
                                f"test_outcome:{fact['name']}": fact["test_outcome"],
                            }
                        )
                        log = Path(str(fact["failure_log"]))
                        if log.is_file():
                            node.add_output(
                                role="pytest-failure-log",
                                path=log,
                                media_type="application/x-ndjson",
                            )
                    _PYTEST_FACTS.clear()

                try:
                    yield node
                except GateUnknown as exc:
                    record_facts()
                    node.mark_unavailable(str(exc))
                    raise
                except BaseException:
                    record_facts()
                    raise
                record_facts()

        return recorded()

    def close(self, passed: bool) -> None:
        if self.run is not None:
            state = "passed" if passed else "failed"
            self.run.close(state)
            # worker-evidence-handoff: the ONE producer call. It acts only when
            # the controller requested a handoff for this reserved worker gate,
            # and never changes the exit status.
            from literate_ai.worker_evidence_handoff import produce_for_run

            produce_for_run(self.run, suite=self.suite, gates=E4_GATES, run_state=state)


def _windows() -> bool:
    return os.name == "nt"


def _environment_python(environment: Path) -> Path:
    return environment / ("Scripts/python.exe" if _windows() else "bin/python")


def _template_commands() -> list[dict[str, object]]:
    """This host's required commands from the repository worker template.

    `literate.worker-template.json` is the one declaration of worker
    prerequisites; `litai worker align` reads the same entries.
    """

    family = {"nt": "windows"}.get(os.name) or (
        "macos" if sys.platform == "darwin" else "linux"
    )
    template = json.loads((ROOT / "literate.worker-template.json").read_text())
    return [
        item if isinstance(item, dict) else {"name": item}
        for item in template["platforms"][family]["commands"]
    ]


def _fallback_tool_directories(commands: list[dict[str, object]]) -> list[str]:
    """Directories appended after PATH, so they never shadow system tools."""

    if not _windows():
        return []
    return [
        str(directory)
        for item in commands
        for directory in item.get("fallback_paths", [])  # type: ignore[union-attr]
        if Path(str(directory)).is_dir()
    ]


def _native_tool_directories(commands: list[dict[str, object]]) -> list[str]:
    """Directories, off PATH, where the template says required tools live."""

    if not _windows():
        return []
    candidates = [
        Path(str(directory))
        for item in commands
        for directory in item.get("extra_paths", [])  # type: ignore[union-attr]
    ]
    program_files = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    vswhere = Path(program_files) / "Microsoft Visual Studio/Installer/vswhere.exe"
    for item in commands:
        pattern = item.get("vswhere")
        if not pattern or not vswhere.is_file():
            continue
        found = subprocess.run(
            (str(vswhere), "-latest", "-products", "*", "-find", str(pattern)),
            capture_output=True,
            text=True,
            check=False,
        ).stdout.splitlines()
        if found:
            candidates.append(Path(found[0]).parent)
    return [str(item) for item in candidates if item.is_dir()]


def _pytest_paths(argv: list[str]) -> tuple[Path, Path] | None:
    """The JUnit report and failure log of a profile_pytest-wrapped step."""

    if len(argv) < 2 or argv[1] != _PROFILE_PYTEST:
        return None
    failure = next(a for a in argv if a.startswith(_FAILURE_LOG))
    junit = next(a for a in argv if a.startswith("--junitxml="))
    return (
        ROOT / junit.removeprefix("--junitxml="),
        ROOT / failure.removeprefix(_FAILURE_LOG),
    )


def junit_state(path: Path) -> str:
    """``complete``, ``missing`` or ``partial`` (present but not a whole report).

    Complete means pytest's actual report shape: a ``testsuite`` root, or a
    ``testsuites`` root holding only ``testsuite`` elements, each with integer
    ``tests``, ``failures`` and ``errors`` attributes. Anything else is partial.
    """

    import xml.etree.ElementTree as ElementTree

    if not path.is_file():
        return "missing"
    try:
        root = ElementTree.parse(path).getroot()
    except (ElementTree.ParseError, OSError, ValueError):
        return "partial"
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root)
    else:
        return "partial"
    if not suites or any(suite.tag != "testsuite" for suite in suites):
        return "partial"
    for suite in suites:
        for name in ("tests", "failures", "errors"):
            value = suite.get(name)
            if value is None or not value.isdecimal():
                return "partial"
    return "complete"


def _known_failures(path: Path) -> tuple[int, str | None]:
    """Failures the flushed log PROVES (count, first node id), best-effort.

    Shape-safe: unreadable logs, invalid UTF-8, non-JSON or non-object lines
    prove nothing. A ``bound_exhausted`` record with omitted failures counts.
    An empty or start-only log does NOT prove that no test failed: the log
    owner disables itself after a write failure.
    """

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError):
        return 0, None
    count, first = 0, None
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        if record.get("kind") == "failure":
            count += 1
            if first is None:
                first = str(record.get("nodeid"))[:300]
        elif record.get("kind") == "bound_exhausted":
            omitted = record.get("omitted_failures")
            if isinstance(omitted, int) and omitted > 0:
                count += omitted
    return count, first


def _pytest_outcome(argv: list[str], returncode: int, step: str, elapsed) -> None:
    """W3: pytest's exit status is the outcome; JUnit completeness is a second fact.

    * Any nonzero exit is FAILED with that original exit status, always: a
      known failure is never downgraded, whatever the failure log or JUnit say.
      The failure log only adds what it proves (``test_outcome: failed``); when
      it proves no failed test the test outcome is recorded as ``unknown`` (for
      example a JUnit Errno 22 after passing tests), still a FAILED step.
    * Exit 0 without a complete JUnit report is UNKNOWN, never a pass.
    """

    paths = _pytest_paths(argv)
    if paths is None:
        if returncode:
            raise GateFailure(
                f"{step} failed with exit status {returncode} after {elapsed}s"
            )
        return
    junit, failure_log = paths
    state = junit_state(junit)
    failed, first = _known_failures(failure_log)
    outcome = "passed" if returncode == 0 else "failed" if failed else "unknown"
    _PYTEST_FACTS.append(
        {
            "name": junit.stem,
            "junit_state": state,
            "test_outcome": outcome,
            "failure_log": str(failure_log),
        }
    )
    if returncode:
        detail = (
            f"failure log proves {failed} failed report(s), first {first}"
            if failed
            else "failure log proves no failed test; test outcome unknown"
        )
        raise GateFailure(
            f"{step} failed with exit status {returncode} after {elapsed}s "
            f"({detail}; junit_state={state})"
        )
    if state != "complete":
        raise GateUnknown(
            f"{step} is UNKNOWN: pytest exited 0 but its JUnit report is {state}"
        )


def _run(argv: list[str], environment: dict[str, str], *, step: str) -> None:
    print(f"[windows-release-gate] {step}: {' '.join(argv)}", flush=True)
    started = time.monotonic()
    completed = subprocess.run(argv, cwd=ROOT, env=environment, check=False)
    elapsed = round(time.monotonic() - started, 1)
    _pytest_outcome(argv, completed.returncode, step, elapsed)
    print(f"[windows-release-gate] {step}: passed in {elapsed}s", flush=True)


def installed_e2e_command(python: Path, temporary: Path | None) -> list[str]:
    """The installed-e2e gate, run by the gate environment's interpreter.

    On Windows the PREFIX workspace is the run's short retained ``wg-`` root
    beside the checkout (kept outside it so project discovery never adopts this
    repository); elsewhere it is ``_build``. Every invocation executes; there is
    no result reuse.
    """

    build_root = temporary if temporary is not None else ROOT / "_build"
    return [
        str(python),
        "scripts/installed_e2e_gate.py",
        "--repository",
        str(ROOT),
        "--build-root",
        str(build_root),
        "--require-clean-source",
    ]


def _profiled(python: Path, name: str, reports: Path, pytest_args: list[str]):
    """Run pytest through profile_pytest.py with a flushed failure log, as CI does.

    The pytest arguments are unchanged; only the wrapper prefix is added.
    """

    return [
        str(python),
        _PROFILE_PYTEST,
        f"{_FAILURE_LOG}{reports / f'failures-{name}.ndjson'}",
        str(reports / f"profile-{name}.ndjson"),
        str(reports / f"profile-report-{name}.json"),
        "--",
        *pytest_args,
    ]


def _test_commands(
    python: Path,
    test_workers: str,
    *,
    temporary: Path | None = None,
) -> tuple[list[str], list[str]]:
    reports = temporary if temporary is not None else ROOT / "_build"
    test_temporary = temporary if temporary is not None else TEMPORARY
    # Match hosted CI: qualify the live dependency observation without contention,
    # then run every other test once with the usual workers.
    return (
        _profiled(
            python,
            "windows-admitted-receiver",
            reports,
            [
                "-q",
                "-rA",
                "-o",
                "addopts=",
                f"--basetemp={test_temporary / 'admitted'}",
                f"--junitxml={reports / 'windows-admitted-receiver.xml'}",
                _ADMITTED_RECEIVER_TEST,
            ],
        ),
        # A fixed base directory avoids pytest-current symlink cleanup failures.
        _profiled(
            python,
            "windows-tests",
            reports,
            [
                "-q",
                "-n",
                "0" if test_workers == "1" else test_workers,
                "--dist=loadfile",
                "--maxfail=1",
                f"--deselect={_ADMITTED_RECEIVER_TEST}",
                f"--basetemp={test_temporary / 'pytest'}",
                f"--junitxml={reports / 'windows-tests.xml'}",
                *_TEST_ROOTS,
            ],
        ),
    )


def _run_tests(
    python: Path,
    test_workers: str,
    environment: dict[str, str],
    *,
    temporary: Path | None = None,
) -> None:
    for command in _test_commands(python, test_workers, temporary=temporary):
        _run(command, environment, step="tests")


WINDOWS_GATE_BUDGET_SECONDS = 5400


def _process_tree_tools():
    source = str(Path(__file__).resolve().parents[1] / "src")
    sys.path.insert(0, source)
    try:
        from literate_ai.adapters._processes import (
            create_process_tree_ownership,
            terminate_process_tree,
        )
    finally:
        sys.path.pop(0)
    return create_process_tree_ownership, terminate_process_tree


def _gate_child_command(argv: list[str]) -> list[str]:
    # run_path loads the same script without recursively entering its watchdog.
    return [
        sys.executable,
        "-c",
        "import runpy,sys; path=sys.argv.pop(1); sys.argv[0]=path; "
        "raise SystemExit(runpy.run_path(path)['main']())",
        str(Path(__file__).resolve()),
        *argv,
    ]


def _run_with_budget(
    argv: list[str] | None = None,
    *,
    timeout_seconds: float = WINDOWS_GATE_BUDGET_SECONDS,
) -> int:
    """Bound the complete script, even when a caller permits a longer job."""
    if not 0 < timeout_seconds <= WINDOWS_GATE_BUDGET_SECONDS:
        raise GateFailure(
            "native gate budget must be positive and at most 5400 seconds"
        )
    started = time.monotonic()
    create, terminate = _process_tree_tools()
    owner = create()
    process = None
    try:
        process = subprocess.Popen(
            _gate_child_command(list(sys.argv[1:] if argv is None else argv)),
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            **owner.popen_options,
        )
        owner.bind(process.pid)
        try:
            return process.wait(
                timeout=max(0, timeout_seconds - (time.monotonic() - started))
            )
        except subprocess.TimeoutExpired:
            print(
                f"[windows-release-gate] FAILED: complete gate exceeded "
                f"{timeout_seconds:g} seconds; terminating its owned tree",
                file=sys.stderr,
                flush=True,
            )
            return 124
    finally:
        try:
            if process is not None:
                terminate(process, ownership=owner)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        finally:
            owner.release()


def _run_parallel_checks(
    commands: tuple[tuple[str, list[str]], ...],
    environment: dict[str, str],
    temporary: Path,
) -> None:
    """Run independent checks with owned trees and separate durable streams."""

    def tail(path: Path, limit: int) -> bytes:
        with path.open("rb") as stream:
            stream.seek(max(0, path.stat().st_size - limit))
            return stream.read(limit)

    def log_record(path: Path) -> dict[str, object]:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return {"path": path.name, "bytes": path.stat().st_size, "sha256": digest}

    create_process_tree_ownership, terminate_process_tree = _process_tree_tools()
    jobs = []
    started = time.monotonic()
    try:
        for step, command in commands:
            owner = create_process_tree_ownership()
            stdout = temporary / f"{step}.stdout.log"
            stderr = temporary / f"{step}.stderr.log"
            job = {
                "step": step,
                "owner": owner,
                "process": None,
                "started": time.monotonic(),
                "stdout": stdout,
                "stderr": stderr,
                "command": command,
            }
            jobs.append(job)
            print(
                f"[windows-release-gate] {step}: {' '.join(command)}",
                flush=True,
            )
            # The parent keeps no log handle once the child has its inherited
            # duplicates: none is open while a later check is spawned or
            # terminated, or when the caller removes the log directory.
            with stdout.open("wb") as stdout_stream, stderr.open("wb") as stderr_stream:
                try:
                    process = subprocess.Popen(
                        command,
                        cwd=ROOT,
                        env=environment,
                        stdin=subprocess.DEVNULL,
                        stdout=stdout_stream,
                        stderr=stderr_stream,
                        **owner.popen_options,
                    )
                except OSError as exc:
                    raise GateFailure(f"{step} could not start: {exc}") from exc
                job["process"] = process
                owner.bind(process.pid)
        pending = list(jobs)
        while pending:
            for job in tuple(pending):
                status = job["process"].poll()
                if status is None:
                    continue
                job["seconds"] = time.monotonic() - job["started"]
                pending.remove(job)
                if status or _pytest_paths(job["command"]) is not None:
                    detail = (
                        tail(job["stderr"], 2000) + tail(job["stdout"], 5000)
                    ).decode("utf-8", errors="replace")
                    try:
                        _pytest_outcome(
                            job["command"], status, job["step"], job["seconds"]
                        )
                    except GateFailure as exc:
                        raise type(exc)(
                            f"{exc}; retained logs in {temporary}\n{detail}"
                        ) from None
                print(
                    f"[windows-release-gate] {job['step']}: "
                    f"passed in {job['seconds']:.1f}s; logs in {temporary}",
                    flush=True,
                )
            if pending:
                time.sleep(0.1)
    finally:
        pending_error = sys.exception()
        cleanup_errors = []
        for job in jobs:
            process = job["process"]
            try:
                if process is not None:
                    # Also collect descendants of an already exited root.
                    terminate_process_tree(
                        process, environment=environment, ownership=job["owner"]
                    )
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
            except Exception as exc:
                cleanup_errors.append(f"{job['step']}: {type(exc).__name__}: {exc}")
            finally:
                try:
                    job["owner"].release()
                except Exception as exc:
                    cleanup_errors.append(
                        f"{job['step']} ownership: {type(exc).__name__}: {exc}"
                    )
        results = []
        for job in jobs:
            process = job["process"]
            results.append(
                {
                    "step": job["step"],
                    "exit": None if process is None else process.returncode,
                    "seconds": job.get("seconds", time.monotonic() - job["started"]),
                    "logs": {
                        name: log_record(job[name])
                        for name in ("stdout", "stderr")
                        if job[name].is_file()
                    },
                }
            )
        (temporary / "parallel-verification.json").write_text(
            json.dumps(
                {
                    "schema": "literate-ai/windows-parallel-verification@1",
                    "passed": bool(results)
                    and len(results) == len(commands)
                    and all(item["exit"] == 0 for item in results)
                    and not cleanup_errors,
                    "cleanup_errors": cleanup_errors,
                    "seconds": time.monotonic() - started,
                    "steps": results,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        if cleanup_errors:
            detail = "; ".join(cleanup_errors)
            if pending_error is not None:
                detail = f"{pending_error}; cleanup: {detail}"
            raise GateFailure(f"parallel verification cleanup failed: {detail}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--only",
        action="append",
        choices=STEPS,
        help="run only these steps (diagnostics; a release requires every step)",
    )
    parser.add_argument(
        "--environment",
        type=Path,
        default=ROOT / "_build/python-envs/windows-release-gate",
        help="isolated virtual environment for the gate",
    )
    parser.add_argument(
        "--test-workers",
        default=os.environ.get("PYTHON_TEST_WORKERS", "auto"),
        help="pytest processes: auto (CPU count) or a positive integer; 1 is serial",
    )
    args = parser.parse_args(argv)
    if args.test_workers != "auto" and (
        not args.test_workers.isascii()
        or not args.test_workers.isdecimal()
        or int(args.test_workers) < 1
    ):
        parser.error("--test-workers must be auto or a positive integer")
    selected = tuple(args.only or STEPS)
    environment = dict(os.environ)
    commands = _template_commands()
    environment["PATH"] = os.pathsep.join(
        [
            str(ROOT / "tools/openspec/node_modules/.bin"),
            str(ROOT / "tools/documentation/node_modules/.bin"),
            *_native_tool_directories(commands),
            environment.get("PATH", ""),
            *_fallback_tool_directories(commands),
        ]
    )
    environment.pop("PYTHONPATH", None)
    temporary = None
    if _windows():
        # Keep smoke and test trees beside the checkout, under the worker
        # workspace that the template excludes from Defender scanning, but
        # outside the checkout: project discovery walks up from test fixtures
        # and would otherwise adopt this repository's own project manifest.
        # Each invocation starts empty without deleting an earlier run's failed
        # fixtures or evidence. Keep names short for Windows path limits.
        temporary = Path(tempfile.mkdtemp(prefix="wg-", dir=ROOT.parent))
        print(
            f"[windows-release-gate] retained temporary evidence: {temporary}",
            flush=True,
        )
        environment["TEMP"] = environment["TMP"] = str(temporary)
        environment["GIT_CEILING_DIRECTORIES"] = os.pathsep.join(
            item
            for item in (str(temporary), environment.get("GIT_CEILING_DIRECTORIES"))
            if item
        )
    # Imports of documentation publishing helpers must not create source-tree
    # assets during parallel validation. Preserve each native run's own cache.
    environment["PYTHONPYCACHEPREFIX"] = str(
        (temporary if temporary is not None else ROOT / "_build") / "pc"
    )
    python = _environment_python(args.environment.resolve())
    npm = shutil.which("npm.cmd" if _windows() else "npm", path=environment["PATH"])
    evidence = None
    try:
        evidence = _Evidence()
        if "preflight" in selected:
            with evidence.gate("preflight"):
                required = [str(item["name"]) for item in commands]
                missing = [
                    tool
                    for tool in required
                    if shutil.which(tool, path=environment["PATH"]) is None
                ]
                if missing:
                    raise GateFailure(
                        "required tools are unavailable on PATH: " + ", ".join(missing)
                    )
                print("[windows-release-gate] preflight: passed", flush=True)
        if "environment" in selected:
            with evidence.gate("environment"):
                if not python.is_file():
                    _run(
                        [sys.executable, "-m", "venv", str(args.environment)],
                        environment,
                        step="environment",
                    )
                _run(
                    [str(python), "-m", "pip", "install", "-q", "-e", ".[dev]"],
                    environment,
                    step="environment",
                )
                if npm is None:
                    raise GateFailure("npm is unavailable on PATH")
                for tool in ("openspec", "documentation"):
                    _run(
                        [npm, "--prefix", f"tools/{tool}", "ci"],
                        environment,
                        step="environment",
                    )
        if set(selected) - {"preflight", "environment"} and not python.is_file():
            raise GateFailure("gate environment is missing; run the environment step")
        if "compile" in selected:
            with evidence.gate("compile"):
                _run(
                    [str(python), "-m", "compileall", "-q", "src", "tests"],
                    environment,
                    step="compile",
                )
                _run(
                    [str(python), "-m", "py_compile", *_COMPILED],
                    environment,
                    step="compile",
                )
        if "lint" in selected:
            with evidence.gate("lint"):
                for arguments in (
                    ["check", "src", "tests", "scripts"],
                    ["format", "--check", "src", "tests", "scripts"],
                ):
                    _run(
                        [str(python), "-m", "ruff", *arguments],
                        environment,
                        step="lint",
                    )
        if "openspec" in selected:
            with evidence.gate("openspec"):
                if npm is None:
                    raise GateFailure("npm is unavailable on PATH")
                for tool, script in (
                    ("openspec", "openspec:check"),
                    ("documentation", "documentation:check"),
                ):
                    _run(
                        [npm, "--prefix", f"tools/{tool}", "run", script],
                        environment,
                        step="openspec",
                    )
        wheel_command = None
        if "wheel" in selected:
            timing_root = ROOT / "_build"
            timing_root.mkdir(parents=True, exist_ok=True)
            timing_report = (
                Path(tempfile.mkdtemp(prefix="wg-", dir=timing_root))
                / "wheel-timings.json"
            )
            wheel_command = [
                str(python),
                "scripts/wheel_smoke.py",
                "--require-cache-continuation",
                "--timing-report",
                str(timing_report),
            ]
        if wheel_command is not None and "tests" in selected:
            with evidence.gate("wheel-and-tests"):
                serial, remaining = _test_commands(
                    python, args.test_workers, temporary=temporary
                )
                # The live deadline control completes without either competing
                # ladder.
                _run(serial, environment, step="tests")
                _run_parallel_checks(
                    (("wheel", wheel_command), ("tests", remaining)),
                    environment,
                    temporary,
                )
        elif wheel_command is not None:
            _run(wheel_command, environment, step="wheel")
        elif "tests" in selected:
            _run_tests(python, args.test_workers, environment, temporary=temporary)
        if "installed-e2e" in selected:
            # TEST-CACHE-001 row 8: the same installed-CLI proof `make
            # release-check` runs, against the committed HEAD of a clean tree.
            with evidence.gate("installed-e2e"):
                _run(
                    installed_e2e_command(python, temporary),
                    environment,
                    step="installed-e2e",
                )
    except GateFailure as exc:
        print(f"[windows-release-gate] FAILED: {exc}", file=sys.stderr, flush=True)
        if evidence is not None:
            evidence.close(False)
        return 1
    # Only a complete run of every gate is release evidence.
    if evidence is not None:
        evidence.close(selected == STEPS)
    print("[windows-release-gate] all selected steps passed", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(_run_with_budget())

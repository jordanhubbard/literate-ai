"""Row 9 front door: the opt-in roadmap subgate script (proposed P4).

Default route: with no enabled reviewed profile the script reports exactly the
canonical text and status, and loads none of the consumer owner's modules.
Configured route (TEST profile and TEST key only, real producer, real zero-child
consumer, real bound unit, the owner's production gates): a cold run publishes
and passes, a warm run reuses with no unit, a cyclic roadmap fails with the
canonical text every time and is never reused. Classes that need the reviewed
runtime skip (Unsupported) elsewhere, never pass.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import warnings
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from literate_ai import row9_roadmap_subgate as subgate
from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.application.roadmap_dependencies import RoadmapDependencyError
from tests.critical.test_mediated_input_selection import _SignedFixture
from tests.support.development_evidence_fixtures import (
    BOUND_QUEUE,
    bound_project_files,
)

REPOSITORY = Path(__file__).resolve().parents[2]
SCRIPT = REPOSITORY / "scripts" / "check_roadmap_dependencies.py"
OWNER_MODULES = (
    "literate_ai.adapters.development_evidence",
    "literate_ai.adapters.mediated_input_selection",
    "literate_ai.adapters.roadmap_unit_bridge",
    "literate_ai.adapters.roadmap_unit",
)
CYCLIC_ROADMAP = (
    "### [ ] AAA-001 — Work\n\n- **Completion prerequisites:** AAA-002\n\n"
    "### [ ] AAA-002 — Other\n\n- **Completion prerequisites:** AAA-001\n"
).encode()
_PROBE = """
import json, runpy, sys
namespace = runpy.run_path(sys.argv[1])
status = namespace["main"](["check_roadmap_dependencies.py", sys.argv[2]])
owner = [name for name in json.loads(sys.argv[3]) if name in sys.modules]
print("\\n@@" + json.dumps({"status": status, "owner_modules": owner}))
"""


def canonical(root: Path) -> tuple[int, str, str]:
    try:
        require_project_roadmap_acyclic(root)
    except RoadmapDependencyError as exc:
        return 1, "", f"{exc.code}: {exc.message}\n"
    return 0, subgate.CANONICAL_PASS_LINE + "\n", ""


# D72 (open defect, coordinated repair wave): on Python 3.15 the DSSE decoder's
# ``base64.b64decode(value, altchars=b"-_", validate=True)`` emits a
# DeprecationWarning for standard-alphabet input. It is unrelated to this front
# door and is not suppressed anywhere: script_main records warnings instead of
# printing them and excludes only that one known warning, matched by category,
# file, line and message. Any other warning, including any other
# DeprecationWarning from dsse.py, fails the test.
#
# This is component-test isolation ONLY. It does not prove that the real CLI's
# stderr is byte-identical: a real script process may still print the D72
# warning. Remove this exclusion when the D72 repair lands; D72 must be repaired
# before combined, unfiltered acceptance.
D72_WARNING_CATEGORY = DeprecationWarning
D72_WARNING_FILE = ("literate_ai", "security", "evidence", "dsse.py")
D72_WARNING_SOURCE = 'base64.b64decode(value, altchars=b"-_", validate=True)'
D72_WARNING_MESSAGE = re.compile(
    r"invalid character '.' in Base64 data with altchars=b'-_' and "
    r"validate=True will be an error in future Python versions"
)


def d72_warning_line() -> int:
    """The one dsse.py line that makes the D72 call (found, not hard-coded)."""
    source = REPOSITORY.joinpath("src", *D72_WARNING_FILE).read_text()
    lines = [
        number
        for number, text in enumerate(source.splitlines(), start=1)
        if D72_WARNING_SOURCE in text
    ]
    if len(lines) != 1:
        raise AssertionError(f"D72 call site is not unique in dsse.py: {lines}")
    return lines[0]


def is_d72_warning(caught: warnings.WarningMessage) -> bool:
    return (
        caught.category is D72_WARNING_CATEGORY
        and Path(caught.filename).parts[-len(D72_WARNING_FILE) :] == D72_WARNING_FILE
        and caught.lineno == d72_warning_line()
        and D72_WARNING_MESSAGE.fullmatch(str(caught.message)) is not None
    )


def script_main(root: Path) -> tuple[int, str, str]:
    """Run the real script's ``main``; return its exit status, stdout and stderr.

    Warnings are recorded rather than printed, so stderr is the script's own
    output. Only the known D72 warning is excluded; any other fails here.
    """
    import runpy

    namespace = runpy.run_path(str(SCRIPT))
    out, err = io.StringIO(), io.StringIO()
    with (
        redirect_stdout(out),
        redirect_stderr(err),
        warnings.catch_warnings(record=True) as caught,
    ):
        warnings.simplefilter("always")
        status = namespace["main"](["check_roadmap_dependencies.py", str(root)])
    unexpected = [str(w.message) for w in caught if not is_d72_warning(w)]
    if unexpected:
        raise AssertionError(f"unexpected warnings from the script: {unexpected}")
    return status, out.getvalue(), err.getvalue()


class DefaultRouteTests(unittest.TestCase):
    """No configuration: today's canonical behaviour, no owner module loaded."""

    def test_unconfigured_route_is_the_canonical_check(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            home = base / "home"
            home.mkdir(mode=0o700)
            for name, files in (
                ("pass", None),
                ("cyclic", {BOUND_QUEUE: CYCLIC_ROADMAP}),
            ):
                with self.subTest(project=name):
                    root = bound_project_files(base / name, files)
                    done = subprocess.run(
                        [
                            sys.executable,
                            "-c",
                            _PROBE,
                            str(SCRIPT),
                            str(root),
                            json.dumps(OWNER_MODULES),
                        ],
                        env={
                            "HOME": str(home),
                            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                            "PYTHONPATH": str(REPOSITORY / "src"),
                            "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
                        },
                        capture_output=True,
                        text=True,
                        timeout=120,
                        check=False,
                    )
                    out, _, report = done.stdout.rpartition("\n@@")
                    report = json.loads(report)
                    status, expected_out, expected_err = canonical(root)
                    self.assertEqual(
                        (report["status"], out, done.stderr),
                        (status, expected_out, expected_err),
                    )
                    self.assertEqual(report["owner_modules"], [])


def commit_fixture(root: Path, message: str) -> None:
    """Commit ONLY this unique fixture repository, with a repo-local identity.

    The script records the REAL ``git_revision``; nothing mocks it. No global or
    system git configuration is read or written.
    """
    environment = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
    }
    identity = ["-c", "user.name=row9-test", "-c", "user.email=row9-test@invalid"]
    if not (root / ".git").exists():
        subprocess.run(
            ["git", "init", "-q", str(root)], env=environment, check=True, timeout=60
        )
    for arguments in (["add", "-A"], [*identity, "commit", "-q", "-m", message]):
        subprocess.run(
            ["git", "-C", str(root), *arguments],
            env=environment,
            check=True,
            timeout=60,
        )


class ConfiguredRouteTests(_SignedFixture):
    """TEST profile only: the operator-private file is the fixture's TEST file."""

    def setUp(self) -> None:
        super().setUp()
        from literate_ai.contracts.mediated_consumer_inventory import (
            runtime_module_inventory,
        )

        reviewed = runtime_module_inventory(self.runtime.name).toolchain_identity
        self.direct_runtime_reviewed = (
            reviewed == subgate.default_toolchain_discovery(30).identity
        )
        commit_fixture(self.root, "fixture")
        # The isolated per-measurement TEST configuration, selected the way the
        # routing contract says: LITAI_CONFIG_DIR / LITAI_STATE_DIR only.
        isolated = mock.patch.dict(
            os.environ,
            {
                "LITAI_CONFIG_DIR": str(self.inputs.config_root),
                "LITAI_STATE_DIR": str(self.inputs.state_root),
            },
        )
        isolated.start()
        self.addCleanup(isolated.stop)

    def counted_units(self):
        """Count every real unit start (the gate) and process start."""
        units = []
        real = subgate.RunUnitGate.__call__

        def counted(gate, deadline, handoff):
            units.append(gate)
            return real(gate, deadline, handoff)

        return units, mock.patch.object(subgate.RunUnitGate, "__call__", counted)

    def test_hint_is_engaged_for_the_test_profile(self) -> None:
        self.assertTrue(subgate.routing_hint().engaged)

    def test_cold_publishes_then_warm_reuses_with_no_unit_and_no_spawn(self) -> None:
        if not self.direct_runtime_reviewed:
            self.skipTest(
                "Unsupported: the reviewed inventory is not the direct runtime (P2)"
            )
        self.assertFalse(any(self.inputs.index_root.rglob("*")))
        units, counting = self.counted_units()
        with counting:
            self.assertEqual(script_main(self.root), canonical(self.root))
        self.assertEqual(len(units), 1)
        published = sorted(p for p in self.inputs.index_root.rglob("*") if p.is_file())
        self.assertTrue(published, "the cold run published nothing")
        units, counting = self.counted_units()
        spawn = mock.patch.object(subprocess, "Popen", wraps=subprocess.Popen)
        fork = mock.patch.object(os, "fork", wraps=os.fork)
        with counting, spawn as popen, fork as forked:
            warm = script_main(self.root)
        self.assertEqual(warm, canonical(self.root))
        self.assertEqual((len(units), popen.call_count, forked.call_count), (0, 0, 0))

    def test_cyclic_roadmap_fails_canonically_and_is_never_reused(self) -> None:
        (self.root / BOUND_QUEUE).write_bytes(CYCLIC_ROADMAP)
        commit_fixture(self.root, "cyclic")
        expected = canonical(self.root)
        self.assertEqual(expected[0], 1)
        units, counting = self.counted_units()
        canonical_calls = []
        real_check = require_project_roadmap_acyclic

        def spied(root, *args, **kwargs):
            canonical_calls.append(root)
            return real_check(root, *args, **kwargs)

        spy = mock.patch(
            "literate_ai.adapters.roadmap_dependencies.require_project_roadmap_acyclic",
            spied,
        )
        with counting, spy:
            for _ in range(2):
                self.assertEqual(script_main(self.root), expected)
        # One real unit per run, never a SKIP, never a retry, never canonical.
        self.assertEqual((len(units), canonical_calls), (2, []))


class D72ExclusionControls(unittest.TestCase):
    """The D72 exclusion matches only the known warning; others still fail."""

    def warning(
        self,
        *,
        category=DeprecationWarning,
        filename=None,
        lineno=None,
        message="invalid character '/' in Base64 data with altchars=b'-_' "
        "and validate=True will be an error in future Python versions",
    ):
        return warnings.WarningMessage(
            category(message),
            category,
            filename or str(REPOSITORY.joinpath("src", *D72_WARNING_FILE)),
            d72_warning_line() if lineno is None else lineno,
        )

    def test_only_the_known_d72_warning_is_excluded(self) -> None:
        self.assertTrue(is_d72_warning(self.warning()))
        for name, caught in (
            ("other message", self.warning(message="something else is deprecated")),
            ("other line", self.warning(lineno=d72_warning_line() + 1)),
            ("other file", self.warning(filename="/x/literate_ai/other.py")),
            ("other category", self.warning(category=FutureWarning)),
        ):
            with self.subTest(name):
                self.assertFalse(is_d72_warning(caught))

    def test_an_unrelated_deprecation_warning_fails_the_script_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            script = Path(temporary) / "warns.py"
            script.write_text(
                "import warnings\n"
                "def main(argv):\n"
                "    warnings.warn_explicit(\n"
                "        'an unrelated deprecation', DeprecationWarning,\n"
                f"        {str(REPOSITORY.joinpath('src', *D72_WARNING_FILE))!r},\n"
                f"        {d72_warning_line()})\n"
                "    return 0\n"
            )
            with mock.patch(f"{__name__}.SCRIPT", script):
                with self.assertRaisesRegex(AssertionError, "an unrelated deprecation"):
                    script_main(Path(temporary))


if __name__ == "__main__":
    unittest.main()

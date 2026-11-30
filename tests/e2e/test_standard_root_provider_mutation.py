"""A provider run during root finalization cannot publish a stale lock set.

Real: initialization, ``litai lock``, every Component lock file, the
project-configured source-intelligence command (an executable on PATH that
rewrites, adds or removes a lock when it synchronizes), validation, lock-set and
snapshot reads, the public ``rebuild`` handler, combine and both writers.
Injected: accepted member execution and the installed-distribution lookup.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.adapters.component_lock_application import (
    current_project_component_lock_identities,
)
from literate_ai.adapters.locked_generation_authority import (
    FilesystemLockedGenerationAuthorityReader,
)
from literate_ai.adapters.project_initialization import initialize_project
from literate_ai.adapters.project_validation import (
    validated_project_authority_identity,
)
from literate_ai.adapters.standard_lifecycle_binding import (
    InstalledFrameworkDistribution,
    InstalledFrameworkDistributionMember,
    ResolvedStandardProjectLifecycleDriver,
)
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    ProjectTestReceiptProvisional,
    ProjectTestSummary,
    RepositoryParentSelection,
    StandardProjectLifecycleDriver,
    VersionedContentRef,
    canonical_identity,
    load_current_standard_lifecycle_policy,
    rebuild_project_authority_identity,
)
from literate_ai.contracts.native_root_continuation import NativeRootRunPolicy
from literate_ai.projects import load_project
from literate_ai.test_receipts import publish_new_candidate_bytes
from tests.support import fixtures_test_cli_rebuild as cli_fixture
from tests.support.fixtures_test_project_cli import refresh_authority_review

POLICY = load_current_standard_lifecycle_policy()
RUNNER = canonical_identity("standard-runner")
RECEIPT_POLICY = ProjectTestReceiptPolicy(
    POLICY.policy_id,
    POLICY.policy_version,
    RUNNER,
    tuple(sorted(POLICY.required_evidence_kinds)),
    1,
)
DISTRIBUTION = InstalledFrameworkDistribution(
    "literate-ai",
    "1.1.0",
    (
        InstalledFrameworkDistributionMember(
            "literate_ai/__init__.py", 1, "sha256:" + "a" * 64
        ),
    ),
)
DRIVER = StandardProjectLifecycleDriver(DISTRIBUTION.identity, POLICY.identity)
WRITERS = {
    "receipt-writer": "_update_project_test_receipt_bytes",
    "candidate-writer": "_write_standard_candidate",
}
ROOTS = ("litai/components/alpha", "litai/components/beta", "litai/components/shared")

# A CodeGraph-protocol provider. Once armed, its next synchronization performs
# the planned lock mutation, exactly as any project-configured command could.
PROVIDER = r"""#!__PYTHON__
import json, os, shutil, sqlite3, sys
from pathlib import Path
control = Path(__file__).resolve().parent
arguments = sys.argv[1:]
armed = (control / "armed").exists()
with (control / "calls.jsonl").open("a") as log:
    log.write(json.dumps({"argv": arguments[:1], "armed": armed}) + "\n")
if arguments == ["--version"]:
    print("1.6.2")
elif arguments[:1] in (["init"], ["sync"]):
    if armed and not (control / "done").exists():
        for operation in json.loads((control / "mutation.json").read_text()):
            if operation["op"] == "copy":
                temporary = operation["dst"] + ".provider"
                shutil.copyfile(operation["src"], temporary)
                os.replace(temporary, operation["dst"])
            else:
                os.unlink(operation["dst"])
        (control / "done").write_text("1")
    index = Path(arguments[1]) / ".codegraph"
    index.mkdir(exist_ok=True)
    connection = sqlite3.connect(index / "codegraph.db")
    connection.execute("CREATE TABLE IF NOT EXISTS fixture (value TEXT)")
    connection.commit()
    connection.close()
elif arguments[:2] == ["status", "--json"]:
    root = arguments[2]
    print(json.dumps({
        "initialized": True, "projectPath": root,
        "indexPath": str(Path(root) / ".codegraph"), "version": "1.6.2",
        "pendingChanges": {"added": 0, "modified": 0, "removed": 0},
        "worktreeMismatch": None, "fileCount": 0, "nodeCount": 0, "edgeCount": 0,
        "index": {"builtWithVersion": None, "builtWithExtractionVersion": None,
                  "currentExtractionVersion": 1, "reindexRecommended": False},
    }))
else:
    sys.exit(2)
"""


def _document(template: str, name: str, provides=(), requires=()) -> str:
    text = template.replace(
        "display_name: Portable greeting application", f"display_name: {name}"
    ).replace("sample: true", "sample: false")
    head = "provides:\n  - name: application.portable-json\n    version: 1.0.0\n"
    for item in provides:
        text = text.replace(
            head,
            head + f"  - name: {item}\n    version: 1.0.0\n    interface:\n"
            "      uri: interfaces/shared.md\n      pin: null\n",
        )
    if requires:
        text = text.replace(
            "requires: []",
            "requires:\n"
            + "".join(
                f"  - requirement_id: {item.replace('.', '-')}\n"
                f"    capability: {item}\n"
                '    version_range: ">=1,<2"\n'
                "    dependency_kind: generation\n"
                "    optional: false\n"
                "    constraints: []\n"
                for item in requires
            ),
        )
    return text.replace("# Portable greeting application", f"# {name}")


def _lock(project: Path, relative: str, *flavors: str) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "literate_ai.cli",
            "lock",
            relative,
            "--target",
            "host",
            *(f"--flavor={item}" for item in flavors),
        ],
        cwd=project,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise AssertionError(f"lock {relative}: {result.stdout}{result.stderr}")


class _Path:
    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def __enter__(self):
        self.original = os.environ["PATH"]
        os.environ["PATH"] = f"{self.directory}{os.pathsep}{self.original}"

    def __exit__(self, *_exc):
        os.environ["PATH"] = self.original


def _template(root: Path, *, native: bool) -> Path:
    """Three committed roots; alpha and beta both lock the shared dependency."""
    project = root / "project"
    initialize_project(
        project,
        parent_selection=RepositoryParentSelection.root(),
        source_intelligence_provider="none",
        flavor_selectors=("+python", "+bazel", "+macos"),
    )
    framework = project / "litai"
    template = (framework / "samples/hello-component/component.md").read_text()
    for name, provides, requires in (
        ("shared", ("fixture.shared",), ()),
        ("alpha", (), ("fixture.shared",)),
        ("beta", (), ("fixture.shared",)),
    ):
        directory = framework / "components" / name
        directory.mkdir(parents=True)
        (directory / "component.md").write_text(
            _document(template, name, provides, requires)
        )
        if provides:
            (directory / "interfaces").mkdir()
            (directory / "interfaces/shared.md").write_text(
                "# Shared capability 1.0\n\nReturns a stable greeting prefix.\n"
            )
    control = root / "provider"
    control.mkdir()
    provider = control / "codegraph-s6"
    provider.write_text(PROVIDER.replace("__PYTHON__", sys.executable))
    provider.chmod(provider.stat().st_mode | stat.S_IXUSR)
    manifest_path = framework / "literate.project.json"
    manifest = json.loads(manifest_path.read_text())
    stages = dict.fromkeys(manifest["source_intelligence"]["stages"], "off")
    stages["project-maintenance"] = "required"
    manifest.update(
        project_id="fixture",
        lifecycle_driver=DRIVER.to_dict(),
        test_receipt_policy=RECEIPT_POLICY.to_dict(),
        source_intelligence={
            **manifest["source_intelligence"],
            "provider_id": "codegraph-cli",
            "command": "codegraph-s6",
            "minimum_version": "1.6.0",
            "artifact_path": ".codegraph/codegraph.db",
            "stages": stages,
        },
    )
    if native:
        manifest["native_root_run_policy"] = NativeRootRunPolicy(1800, 3).to_dict()
    manifest_path.write_text(json.dumps(manifest, indent=2))
    refresh_authority_review(project)
    stash = root / "stash"
    stash.mkdir()
    with _Path(control):
        # An equally valid alternative selection for the shared dependency.
        _lock(project, "litai/components/shared", "-bazel")
        shutil.copyfile(
            framework / "components/shared/component.lock.json",
            stash / "shared-alternative.json",
        )
        for relative in (*ROOTS, "litai/samples/hello-component"):
            _lock(project, relative)
    hello = framework / "samples/hello-component/component.lock.json"
    shutil.copyfile(hello, stash / "hello.json")
    hello.unlink()
    (control / "calls.jsonl").unlink(missing_ok=True)
    return root


def _apply(plan) -> None:
    for operation in plan:
        if operation["op"] == "copy":
            temporary = operation["dst"] + ".binding"
            shutil.copyfile(operation["src"], temporary)
            os.replace(temporary, operation["dst"])
        else:
            os.unlink(operation["dst"])


class _DistributionObserver:
    """The installed-binding callback; once armed it mutates exactly once.

    ``after-members`` fires at the first binding observation after every member
    ran. A writer name fires only inside that publication owner's own callback.
    """

    def __init__(self, control: Path, mutator: str, plan, candidate: Path) -> None:
        self.control, self.mutator, self.plan = control, mutator, plan
        self.candidate = candidate
        self.fired = False
        self.candidate_visible_when_fired = None
        # Final-path visibility at every binding callback inside the candidate
        # publication owner, mutating or not.
        self.candidate_visible_in_writer: list[bool] = []

    def __call__(self):
        if self._inside("_write_standard_candidate"):
            self.candidate_visible_in_writer.append(self.candidate.exists())
        if (
            not self.fired
            and self.mutator in ("after-members", *WRITERS)
            and (self.control / "armed").exists()
            and (
                self.mutator == "after-members"
                or (self.mutator in WRITERS and self._inside(WRITERS[self.mutator]))
            )
        ):
            self.fired = True
            self.candidate_visible_when_fired = self.candidate.exists()
            _apply(self.plan)
        return DISTRIBUTION

    @staticmethod
    def _inside(name: str) -> bool:
        frame = sys._getframe()
        while frame is not None:
            if frame.f_code.co_name == name:
                return True
            frame = frame.f_back
        return False


class _CandidateCallbackSpy:
    """Observe the existing candidate publisher's own ``current`` callback.

    Each call records whether the final path existed on entry and, when the
    callback refused, whether it existed after the refusal. With the
    ``candidate-callback`` mutator the first call also mutates the lock set.
    """

    def __init__(self, mutator: str, plan) -> None:
        self.mutator, self.plan = mutator, plan
        self.records: list[tuple[str, bool, bool | None]] = []

    def __call__(self, destination, content, current, **kwargs):
        def observed():
            entry = destination.exists()
            if self.mutator == "candidate-callback" and not self.records:
                _apply(self.plan)
            try:
                current()
            except BaseException:
                self.records.append(("refused", entry, destination.exists()))
                raise
            self.records.append(("accepted", entry, None))

        return publish_new_candidate_bytes(destination, content, observed, **kwargs)


def spy_records(case):
    return case.spy.records


class CandidatePublicationOrderTests(unittest.TestCase):
    """The existing no-clobber publisher calls its owner callback only before."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.destination = self.root / "candidate.json"

    def test_callback_runs_once_before_the_link_and_never_after(self):
        seen = []
        publish_new_candidate_bytes(
            self.destination,
            b"{}\n",
            lambda: seen.append(self.destination.exists()),
            verify=lambda path: seen.append(("verify", path.read_bytes())),
        )
        self.assertEqual(seen, [False, ("verify", b"{}\n")])
        self.assertEqual(
            sorted(p.name for p in self.root.iterdir()), ["candidate.json"]
        )

    def test_refusing_callback_publishes_nothing_and_leaves_no_stage(self):
        def refuse():
            self.assertFalse(self.destination.exists())
            raise RuntimeError("refused")

        with self.assertRaises(RuntimeError):
            publish_new_candidate_bytes(self.destination, b"{}\n", refuse)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_destination_is_never_replaced(self):
        self.destination.write_bytes(b"winner\n")
        calls = []
        with self.assertRaises(OSError):
            publish_new_candidate_bytes(
                self.destination, b"{}\n", lambda: calls.append(1)
            )
        self.assertEqual(calls, [])
        self.assertEqual(self.destination.read_bytes(), b"winner\n")


class StandardRootProviderMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._directory = tempfile.TemporaryDirectory()
        base = Path(cls._directory.name).resolve()
        cls.templates = {
            native: _template(base / ("native" if native else "plain"), native=native)
            for native in (False, True)
        }

    @classmethod
    def tearDownClass(cls):
        cls._directory.cleanup()

    def run_case(
        self,
        *,
        native: bool,
        variant: str,
        mutator: str = "provider",
        update_receipt: bool = True,
    ):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve() / "case"
        shutil.copytree(self.templates[native], root, symlinks=True)
        project, control, stash = root / "project", root / "provider", root / "stash"
        components = project / "litai/components"
        plan = {
            "none": [],
            "rewrite-shared": [
                {
                    "op": "copy",
                    "src": str(stash / "shared-alternative.json"),
                    "dst": str(components / "shared/component.lock.json"),
                }
            ],
            "add-root": [
                {
                    "op": "copy",
                    "src": str(stash / "hello.json"),
                    "dst": str(
                        project / "litai/samples/hello-component/component.lock.json"
                    ),
                }
            ],
            "remove-root": [
                {"op": "delete", "dst": str(components / "beta/component.lock.json")}
            ],
        }[variant]
        (control / "mutation.json").write_text(
            json.dumps(plan if mutator == "provider" else [])
        )
        candidate = root / "candidate.json"
        observer = _DistributionObserver(control, mutator, plan, candidate)
        spy = _CandidateCallbackSpy(mutator, plan)
        self.spy = spy
        binding = ResolvedStandardProjectLifecycleDriver(
            DRIVER, DISTRIBUTION, POLICY, observer, lambda: POLICY
        )
        before = current_project_component_lock_identities(load_project(project))
        members = []

        def execute(current, _binding, _args, component, label, **kwargs):
            validated = validated_project_authority_identity(
                current.root, synchronize_source_intelligence=False
            )
            snapshot = FilesystemLockedGenerationAuthorityReader().read(
                component,
                target_name="host",
                flavor_selectors=current.flavor_selectors_for(component, ()),
                flavor_roots=current.roots("flavor"),
            )
            lock = snapshot.authority.lock.identity
            evidence = {
                kind: canonical_identity((label, kind))
                for kind in POLICY.required_evidence_kinds
            }
            evidence["test-runner"] = RUNNER
            receipt = ProjectTestReceipt(
                project_id="fixture",
                project_revision_identity=rebuild_project_authority_identity(
                    validated, (lock,)
                ),
                subject_identity=canonical_identity((label, "subject")),
                suite=VersionedContentRef(
                    "test-suite",
                    POLICY.policy_id,
                    POLICY.policy_version,
                    POLICY.identity,
                ),
                outcome="passed",
                summary=ProjectTestSummary(3, 3, 0, 0),
                result_identity=canonical_identity((label, "result")),
                evidence=tuple(
                    ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())
                ),
            )
            member = ProjectTestReceiptFinalizedCandidate.finalize(
                ProjectTestReceiptProvisional(
                    evidence["lifecycle-request"],
                    evidence["lifecycle-command"],
                    canonical_identity((label, "cache-control")),
                    (lock,),
                    receipt.identity,
                    receipt,
                ),
                source_cache_decision_identity=evidence["source-cache-decision"],
                source_cache_lifecycle_identity=evidence["source-cache-lifecycle"],
            )
            kwargs["observer"](
                SimpleNamespace(finalized_receipt=member),
                None,
                SimpleNamespace(locked_authority_snapshot=snapshot),
                None,
            )
            members.append(label)
            if len(members) == len(ROOTS):
                (control / "armed").write_text("1")
            result = cli_fixture.RebuildCliTests()._component_rebuild_result(
                label, update_receipt=False
            )
            result["component_lock_identity"] = lock.uri
            result["component_lock_identities"] = [lock.uri]
            return result

        with (
            _Path(control),
            patch("literate_ai.cli.rebuild.publish_new_candidate_bytes", spy),
            patch(
                "literate_ai.cli.rebuild.resolve_standard_project_lifecycle_driver",
                return_value=binding,
            ),
            patch(
                "literate_ai.cli.rebuild._standard_rebuild_one_component",
                side_effect=execute,
            ),
        ):
            status, envelope = cli_fixture.invoke(
                "rebuild",
                ".",
                "--project",
                str(project),
                "--allow-host-execution",
                *(("--update-receipt",) if update_receipt else ()),
                "--candidate-receipt",
                str(candidate),
            )
        calls = [
            json.loads(line)
            for line in (control / "calls.jsonl").read_text().splitlines()
        ]
        after = current_project_component_lock_identities(load_project(project))
        self.assertEqual(members, list(ROOTS))
        # The provider synchronized after every member ran, and mutated then.
        self.assertIn({"argv": ["sync"], "armed": True}, calls)
        self.assertTrue((control / "done").exists())
        self.assertEqual(observer.fired, mutator in ("after-members", *WRITERS))
        # The publisher's callback runs at most once, never after publication:
        # the final path is absent inside it, including when it mutates or
        # refuses, and stays absent after a refusal.
        self.assertLessEqual(len(spy.records), 1, spy.records)
        for outcome, entry, after_refusal in spy.records:
            self.assertFalse(entry, spy.records)
            if outcome == "refused":
                self.assertFalse(entry, spy.records)
                self.assertFalse(after_refusal, spy.records)
        if observer.fired:
            self.assertFalse(observer.candidate_visible_when_fired)
        self.assertNotIn(True, observer.candidate_visible_in_writer)
        if native and mutator == "candidate-writer":
            self.assertTrue(observer.candidate_visible_in_writer)
        if mutator == "candidate-callback":
            self.assertEqual(spy.records[0][0], "refused", spy.records)
        tracked = project / "litai/verification/current.json"
        self.assertEqual([p.name for p in tracked.parent.glob(".current.json.*")], [])
        if variant == "none":
            self.assertEqual(after, before)
        else:
            self.assertNotEqual(after, before)
        return (
            status,
            envelope,
            project / "litai/verification/current.json",
            candidate,
            after,
        )

    def test_unchanged_provider_run_publishes_the_current_root_set(self):
        for native in (False, True):
            with self.subTest(native=native):
                status, envelope, tracked, candidate, after = self.run_case(
                    native=native, variant="none"
                )
                self.assertEqual(status, 0, envelope)
                for path in (tracked, candidate):
                    written = ProjectTestReceiptFinalizedCandidate.from_dict(
                        json.loads(path.read_text())
                    )
                    self.assertEqual(written.component_lock_identities, after)
                self.assertEqual(tracked.read_bytes(), candidate.read_bytes())
                self.assertEqual(spy_records(self), [("accepted", False, None)])

    def test_provider_lock_mutation_after_members_refuses_both_writes(self):
        for native in (False, True):
            # The first local guard after the provider names each change: a
            # root's own locked-authority snapshot, then the committed root set.
            for variant, code in (
                ("rewrite-shared", "component_lock.changed_during_lifecycle"),
                ("remove-root", "component_lock.missing"),
                ("add-root", "rebuild.standard_lock_set_changed"),
            ):
                with self.subTest(native=native, variant=variant):
                    status, envelope, tracked, candidate, _after = self.run_case(
                        native=native, variant=variant
                    )
                    self.assertNotEqual(status, 0, envelope)
                    self.assertEqual(envelope["error"]["code"], code)
                    self.assertFalse(tracked.exists())
                    self.assertFalse(candidate.exists())

    def test_binding_callback_mutation_is_refused_at_each_commit_owner(self):
        codes = {
            "rewrite-shared": "component_lock.changed_during_lifecycle",
            "remove-root": "component_lock.missing",
            "add-root": "rebuild.standard_lock_set_changed",
        }
        # Direct: the finalization's own effectful binding probe, both paths.
        cases = [
            (native, "after-members", "rewrite-shared", True)
            for native in (False, True)
        ]
        # Nested: a native live run calls the binding back inside each
        # publication owner; the ordinary writers have no effectful callback.
        cases += [
            (True, writer, variant, writer == "receipt-writer")
            for writer in WRITERS
            for variant in codes
        ]
        # Nested in the candidate publisher's own callback, both paths.
        cases += [
            (native, "candidate-callback", variant, False)
            for native in (False, True)
            for variant in codes
        ]
        for native, mutator, variant, update_receipt in cases:
            with self.subTest(native=native, mutator=mutator, variant=variant):
                status, envelope, tracked, candidate, _after = self.run_case(
                    native=native,
                    variant=variant,
                    mutator=mutator,
                    update_receipt=update_receipt,
                )
                self.assertNotEqual(status, 0, envelope)
                self.assertEqual(envelope["error"]["code"], codes[variant])
                self.assertFalse(tracked.exists())
                self.assertFalse(candidate.exists())


if __name__ == "__main__":
    unittest.main()

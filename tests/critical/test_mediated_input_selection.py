"""S4d-3b: the zero-child mediated consumer, its strict protocol and the kernel proof.

A REAL mediated producer publishes REAL signed evidence (private key, store and
index) through the unchanged S4c producer. The zero-child consumer then decides
through the unchanged S4c consumer: graph verification, retention, final
currentness. The production residual gate MISSes (RUN) whenever any residual
is open; it reaches SKIP only for the listed reviewed D71 profile with every
closure held (ADR 0078 D71). The key-purpose gate stays the TEST gate here.

The zero-spawn proof runs the complete consumer in a separate process that,
before importing any selection code, verifies it is a single task, sets
NO_NEW_PRIVS and installs a seccomp filter that KILLS clone, clone3, execve and
execveat. Each positive control (raw clone/clone3/execve/execveat, fork,
posix_spawn, subprocess, a thread, the toolchain probe, the mediation canary,
the mediated runner) must work in an unfiltered baseline and die of SIGSYS
after the filter reported ready. Executing classes need the reviewed runtime,
sealed memfds, seccomp and every mediation feature; elsewhere they skip
(Unsupported), never pass.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import mediated_input_selection as selection
from literate_ai.adapters import native_mediation as mediation
from literate_ai.adapters.builders import discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder
from literate_ai.adapters.development_evidence import (
    DevelopmentEvidenceUnknown,
    decide_development_evidence,
    produce_development_evidence,
    production_residual_gate,
)
from literate_ai.adapters.roadmap_runtime import select_supported_runtime
from literate_ai.adapters.roadmap_unit import (
    roadmap_bound_unit_consumer_identity,
    roadmap_mediated_profile_target_identity,
    run_bound_roadmap_unit,
)
from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge
from literate_ai.application.pinned_test_dispatch import (
    DispatchAction,
    pin_plan_identity,
)
from literate_ai.contracts.roadmap_unit import MEDIATED_CONSUMER_PROFILES
from tests.support.development_evidence_fixtures import (
    BOUND_QUEUE,
    DevelopmentEvidenceInputs,
    bound_project_files,
    bound_project_id,
    write_private,
)

REPOSITORY = Path(__file__).resolve().parents[2]
LINUX = sys.platform == "linux"


def _frames():
    frame = sys._getframe(1)
    while frame is not None:
        yield frame
        frame = frame.f_back


def _TEST_GATE(_value):
    """TEST-ONLY gate (residual and key purpose): treats everything as closed."""
    return frozenset()


_STATE: dict[str, object] = {}


def _skip_reason() -> str | None:
    if "skip" not in _STATE:
        reason = None
        if not LINUX or python_builder._startup_archive_sealing() is None:
            reason = "Unsupported: sealed memfds unavailable"
        else:
            # P2: the reviewed record is the DIRECT-runtime toolchain, so the
            # fixture pins the runtime itself, never a virtual-env launcher.
            toolchain = discover_python_toolchain(
                {}, pinned_command=(str(Path(sys.executable).resolve(strict=True)),)
            )
            _STATE["toolchain"] = toolchain
            if select_supported_runtime(toolchain) is None:
                reason = "Unsupported: the runtime is not a reviewed supported runtime"
            else:
                support = mediation.mediation_support(
                    stage_python=sys.executable, deadline=time.monotonic() + 60
                )
                if not support.supported:
                    reason = f"Unsupported: mediation {support.reason}"
        _STATE["skip"] = reason
    return _STATE["skip"]


# --- Bounded decoding and typed coordinates (no fixture needed) -------------


class BoundedDecodingTests(unittest.TestCase):
    def refused(self, raw, reason, **limits):
        limits.setdefault("maximum_bytes", 1 << 20)
        with self.assertRaises(DevelopmentEvidenceUnknown) as refused:
            selection.bounded_json(raw, **limits)
        self.assertEqual(
            refused.exception.code, f"development_evidence.mediated_selection:{reason}"
        )

    def test_limits_apply_before_any_object_is_built(self) -> None:
        self.assertEqual(
            selection.bounded_json(b'{"a": [1, "x]["]}', maximum_bytes=64),
            {"a": [1, "x]["]},
        )
        self.refused(b"[" * 17 + b"]" * 17, "json_depth")
        self.refused(b"[" + b"0," * 50 + b"0]", "json_nodes", maximum_nodes=40)
        self.refused(b"x" * 65, "json_size", maximum_bytes=64)
        self.refused(b"", "json_size")
        self.refused("{}", "json_size")
        self.refused(b'{"a": 1, "a": 2}', "json_duplicate_key")
        self.refused(b"[NaN]", "json_constant")
        self.refused(b'["unterminated]', "json_shape")
        self.refused(b"]", "json_shape")
        self.refused(b"\xff", "json_invalid")
        with mock.patch.object(
            selection.json, "loads", side_effect=AssertionError("allocated")
        ):
            self.refused(b"[" * 40 + b"]" * 40, "json_depth")

    def test_typed_labels_never_name_a_foreign_path(self) -> None:
        root = Path("/p")
        self.assertEqual(
            selection.data_label_path("roadmap:docs/a.md", root=root, shape="root"),
            root / "docs/a.md",
        )
        self.assertEqual(
            selection.data_label_path("layout:litai", root=root, shape="root"),
            root / "litai",
        )
        for label, shape in (
            ("roadmap:../x", "root"),
            ("roadmap:/etc/passwd", "root"),
            ("roadmap:a/../../b", "root"),
            ("roadmap:a\\b", "root"),
            ("roadmap:", "root"),
            ("roadmap:a//b", "root"),
            ("layout:litai", "contained"),
            ("layout:literate.project.json", "root"),
            ("stdlib:json/__init__.py", "root"),
            ("other:x", "root"),
        ):
            with (
                self.subTest(label=label),
                self.assertRaises(DevelopmentEvidenceUnknown),
            ):
                selection.data_label_path(label, root=root, shape=shape)
        stdlib = Path("/lib/python")
        self.assertEqual(
            selection.stdlib_label_path("stdlib:json/__init__.py", stdlib_dir=stdlib),
            stdlib / "json/__init__.py",
        )
        for label in (
            "stdlib:os/../../etc.py",
            "stdlib:a-b.py",
            "stdlib:x",
            "roadmap:x.py",
            "stdlib:/abs.py",
        ):
            with (
                self.subTest(label=label),
                self.assertRaises(DevelopmentEvidenceUnknown),
            ):
                selection.stdlib_label_path(label, stdlib_dir=stdlib)

    def genuine(self) -> tuple[dict, Path]:
        """A closure document issued by the real owner, below a private root."""

        from literate_ai.projects import PinnedInputClosure

        root = Path(tempfile.mkdtemp(prefix="litai-s4d3b-closure-"))
        self.addCleanup(shutil.rmtree, root, True)
        (root / "docs").mkdir()
        (root / "docs" / "a.md").write_bytes(b"alpha")
        (root / "docs" / "b.md").write_bytes(b"beta!")
        closure = PinnedInputClosure()
        closure.pin(root / "docs" / "a.md", boundary=root, label="roadmap:docs/a.md")
        closure.pin(root / "docs" / "b.md", boundary=root, label="roadmap:docs/b.md")
        closure.pin_absent(
            root / "docs" / "gone" / "c.md",
            boundary=root,
            label="roadmap:docs/gone/c.md",
        )
        return closure.to_dict(), root

    def preflight(self, value, root):
        return selection._closure_hint(
            value,
            maximum_files=8,
            maximum_file=1024,
            total=4096,
            label_path=lambda label: selection.data_label_path(
                label, root=root, shape="root"
            ),
            boundary=root,
        )

    def test_genuine_closure_passes_preflight_with_its_paths(self) -> None:
        value, root = self.genuine()
        inputs, absences = self.preflight(value, root)
        self.assertEqual(
            [path for _labels, _identity, path in inputs],
            [root / "docs" / "a.md", root / "docs" / "b.md"],
        )
        self.assertEqual(
            [(missing, path) for _labels, missing, path in absences],
            # The owner counts from the first missing component to the leaf.
            [(2, root / "docs" / "gone" / "c.md")],
        )

    def test_count_and_byte_budgets_refuse_before_any_read(self) -> None:
        value, root = self.genuine()
        for limits, reason in (
            ({"maximum_files": 2}, "closure_count"),
            ({"total": 6}, "closure_bytes"),
            ({"maximum_file": 4}, "closure_entry"),
        ):
            arguments = {"maximum_files": 8, "maximum_file": 1024, "total": 4096}
            arguments.update(limits)
            with (
                self.subTest(reason=reason),
                self.assertRaises(DevelopmentEvidenceUnknown) as refused,
            ):
                selection._closure_hint(
                    value,
                    label_path=lambda label: selection.data_label_path(
                        label, root=root, shape="root"
                    ),
                    boundary=root,
                    **arguments,
                )
            self.assertEqual(
                refused.exception.code,
                f"development_evidence.mediated_selection:{reason}",
            )

    def test_every_malformed_field_is_refused_by_preflight(self) -> None:
        import copy

        value, root = self.genuine()

        def changed(edit):
            document = copy.deepcopy(value)
            edit(document)
            return document

        long_label = "roadmap:" + "x" * 1017  # 1025 bytes
        cases = {
            "closure_identity": [
                lambda d: d.update(identity="sha256:" + "f" * 64),
                lambda d: d.update(identity="not-an-identity"),
                lambda d: d["inputs"][0].update(content_identity="sha256:" + "e" * 64),
            ],
            "closure_file_count": [
                lambda d: d.update(file_count=999),
                lambda d: d.update(file_count=True),
                lambda d: d.update(file_count="2"),
            ],
            "closure_total_bytes": [
                lambda d: d.update(total_bytes=-1),
                lambda d: d.update(total_bytes=11.0),
            ],
            "closure_label": [
                lambda d: d["inputs"][0].update(labels=[long_label]),
                lambda d: d["inputs"][0].update(labels=[""]),
                lambda d: d["inputs"][0].update(labels=[]),
                lambda d: d["inputs"][1].update(labels=["roadmap:docs/a.md"]),
            ],
            "closure_absence": [
                lambda d: d["absences"][0].update(missing_components=0),
                lambda d: d["absences"][0].update(missing_components=9),
                lambda d: d["absences"][0].update(missing_components="1"),
            ],
            "closure_shape": [
                lambda d: d.update(absences=[]),
                lambda d: d.update(extra=1),
            ],
            "closure_order": [lambda d: d["inputs"].reverse()],
            "coordinate_unsafe": [
                lambda d: d["inputs"][0].update(labels=["roadmap:../a.md"]),
                lambda d: d["absences"][0].update(labels=["roadmap:/etc/x"]),
            ],
            "data_label_unreviewed": [
                lambda d: d["inputs"][0].update(labels=["stdlib:json.py"]),
            ],
            "closure_entry": [lambda d: d["inputs"][0].update(bytes=2048)],
        }
        absent = {"labels": ["layout:litai"], "missing_components": 1}
        cases.update(
            {
                # Two labels of one typed path, unsorted (never owner output).
                "closure_label_order": [
                    lambda d: d["absences"].insert(
                        0,
                        {
                            "labels": ["roadmap:litai", "layout:litai"],
                            "missing_components": 1,
                        },
                    ),
                ],
                # Two separate entries for the SAME typed path (both orders).
                "closure_path_duplicate": [
                    lambda d: (
                        d["absences"].insert(0, dict(absent))
                        or d["absences"].insert(
                            1, {"labels": ["roadmap:litai"], "missing_components": 1}
                        )
                    ),
                    lambda d: (
                        d["absences"].insert(
                            0, {"labels": ["roadmap:litai"], "missing_components": 1}
                        )
                        or d["absences"].insert(1, dict(absent))
                    ),
                ],
            }
        )

        def owner_consistent(edit):
            """Apply ``edit``, then restore the owner's entry order and recompute
            identity, file_count and total_bytes: only the defect remains."""

            def apply(document):
                edit(document)
                for key in ("inputs", "absences"):
                    document[key].sort(key=lambda entry: tuple(entry["labels"]))
                document["file_count"] = len(document["inputs"])
                document["total_bytes"] = sum(
                    entry["bytes"] for entry in document["inputs"]
                )
                identity = {
                    "schema": document["schema"],
                    "inputs": document["inputs"],
                    "absences": document["absences"],
                }
                document["identity"] = selection.canonical_identity(identity).uri

            return apply

        for reason in ("closure_label_order", "closure_path_duplicate"):
            cases[reason] = [owner_consistent(edit) for edit in cases[reason]]
        for reason, edits in cases.items():
            for index, edit in enumerate(edits):
                with self.subTest(reason=reason, case=index):
                    with self.assertRaises(DevelopmentEvidenceUnknown) as refused:
                        self.preflight(changed(edit), root)
                    self.assertEqual(
                        refused.exception.code,
                        f"development_evidence.mediated_selection:{reason}",
                    )


class RuntimeInventoryTests(unittest.TestCase):
    """The reviewed alias registry is verified against the pinned stdlib."""

    def test_each_alias_is_a_literal_assignment_in_its_pinned_installer(self):
        from literate_ai.contracts.mediated_consumer_inventory import (
            RUNTIME_MODULE_INVENTORIES,
        )
        from literate_ai.contracts.roadmap_unit import SUPPORTED_RUNTIMES

        for inventory in RUNTIME_MODULE_INVENTORIES:
            (runtime,) = [
                item for item in SUPPORTED_RUNTIMES if item.name == inventory.runtime
            ]
            stdlib = Path(runtime.stdlib_dir)
            if not stdlib.is_dir():
                self.skipTest("Unsupported: the pinned runtime is not installed")
            for alias, target, installer in inventory.frozen_aliases:
                with self.subTest(alias=alias):
                    self.assertIn(target, inventory.frozen_modules)
                    package = stdlib / installer.replace(".", "/") / "__init__.py"
                    module = stdlib / (installer.replace(".", "/") + ".py")
                    source = (package if package.is_file() else module).read_text()
                    self.assertRegex(
                        source,
                        rf"sys\.modules\[['\"]{re.escape(alias)}['\"]\]\s*=",
                    )


class ProjectionUnwindTests(unittest.TestCase):
    """A failure after the archive seal releases everything (zero fd growth)."""

    def test_injected_directory_failure_leaks_no_descriptor(self) -> None:
        import errno

        reason = _skip_reason()
        if reason is not None:
            self.skipTest(reason)
        from literate_ai.adapters.development_evidence import (
            DevelopmentEvidenceDeadline,
        )
        from literate_ai.contracts.roadmap_unit import SUPPORTED_RUNTIMES

        def descriptors():
            found = {}
            for name in os.listdir("/proc/self/fd"):
                try:
                    found[name] = os.readlink(f"/proc/self/fd/{name}")
                except OSError:
                    continue
            return found

        parent = Path(tempfile.mkdtemp(prefix="litai-s4d3d-unwind-"))
        self.addCleanup(shutil.rmtree, parent, True)
        baseline = descriptors()
        with (
            mock.patch.object(
                selection.tempfile,
                "mkdtemp",
                side_effect=OSError(errno.ENOSPC, "injected"),
            ),
            self.assertRaises(OSError) as raised,
        ):
            selection._bind_projection(
                SUPPORTED_RUNTIMES[0], DevelopmentEvidenceDeadline(60), parent
            )
        self.assertEqual(raised.exception.errno, errno.ENOSPC)
        self.assertEqual(descriptors(), baseline)
        self.assertEqual(os.listdir(parent), [])
        # The positive control: the same call holds, then releases, everything.
        projection, owned, close = selection._bind_projection(
            SUPPORTED_RUNTIMES[0], DevelopmentEvidenceDeadline(60), parent
        )
        self.assertTrue(projection.identity.startswith("sha256:"))
        self.assertNotEqual(descriptors(), baseline)
        close()
        self.assertEqual(descriptors(), baseline)
        self.assertFalse(os.path.exists(owned))


# --- The real signed fixture ------------------------------------------------


class _SignedFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reason = _skip_reason()
        if reason is not None:
            raise unittest.SkipTest(reason)
        cls.toolchain = _STATE["toolchain"]
        cls.runtime = select_supported_runtime(cls.toolchain)
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name).resolve()
        probe = run_bound_roadmap_unit(
            bound_project_files(base / "probe"), toolchain=cls.toolchain, mediation=True
        )
        section = json.loads(probe.documents["S"])["mediation"]
        cls.consumer = roadmap_bound_unit_consumer_identity(mediation=section)
        cls.target = roadmap_mediated_profile_target_identity(cls.runtime)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.inputs = DevelopmentEvidenceInputs(
            self.base,
            workflow=self.consumer,
            target=self.target,
            project_id=bound_project_id(),
        )
        self.root = bound_project_files(self.inputs.project_root)
        self.inputs.write(mediated_profile=MEDIATED_CONSUMER_PROFILES[0].name)
        patcher = self.inputs.patched_user_paths()
        patcher.__enter__()
        self.addCleanup(patcher.__exit__, None, None, None)

    def common(self, **changes):
        arguments = dict(
            project_id=self.inputs.project_id,
            project_root=self.root,
            configuration_path=self.inputs.path,
            residual_gate=_TEST_GATE,
            key_purpose_gate=_TEST_GATE,
        )
        arguments.update(changes)
        return arguments

    def produce(self):
        production = produce_development_evidence(
            run_unit=BoundUnitBridge(
                self.root, toolchain=self.toolchain, mediation=True
            ).run_unit,
            revision=lambda root, deadline: "b" * 40,
            **self.common(),
        )
        self.assertTrue(production.published, production.reason)
        return production

    def produce_with(self, change, *, require_published: bool = True):
        from literate_ai.adapters import roadmap_unit as unit

        real = unit._bound_pin_documents

        def falsified(**kwargs):
            document = json.loads(json.dumps(kwargs["observation_document"]))
            change(document)
            kwargs["observation_document"] = document
            # Self-consistent: the pin's execution-subject role follows S.
            kwargs["subject_observation"] = document["subject_observation"]
            return real(**kwargs)

        with mock.patch.object(unit, "_bound_pin_documents", falsified):
            if require_published:
                return self.produce()
            return produce_development_evidence(
                run_unit=BoundUnitBridge(
                    self.root, toolchain=self.toolchain, mediation=True
                ).run_unit,
                revision=lambda root, deadline: "b" * 40,
                **self.common(),
            )

    def observer(self):
        return selection.MediatedInputObserver(
            self.root, configuration_path=self.inputs.path
        )

    def write_hint(self, key, production) -> Path:
        pin = production.documents.pin
        path = selection.selection_hint_path(self.inputs.index_root, key)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        if path.exists():
            os.chmod(path, 0o600)
        write_private(
            path,
            selection.selection_hint_bytes(key, pin.identity, pin_plan_identity(pin)),
        )
        return path


class ZeroChildConsumerTests(_SignedFixture):
    def test_missing_hint_is_an_honest_run_with_no_documents(self) -> None:
        production = self.produce()
        # The producer published its hint (S4d item 5); remove it.
        selection.selection_hint_path(
            self.inputs.index_root, production.selection
        ).unlink()
        observer = self.observer()
        with mock.patch.object(
            selection.MediatedInputSelection,
            "__init__",
            side_effect=AssertionError("documents issued"),
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertIsNone(decision.scheduled)
        self.assertEqual(
            decision.reason, "development_evidence.mediated_selection:hint_missing"
        )
        self.assertIsNotNone(observer.last_key)

    def test_full_signed_tail_reaches_skip_only_under_test_gates(self) -> None:
        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        self.write_hint(observer.last_key, production)
        with (
            mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")),
            mock.patch.object(os, "fork", side_effect=AssertionError("fork")),
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertEqual(decision.scheduled.pin, production.documents.pin)
        self.assertEqual(decision.scheduled.receipt, production.documents.receipt)
        # D71 (ADR 0078; contracts/mediated_consumer_closure.py): for the
        # LISTED reviewed profile with no unbound execution input, a re-deriving
        # per-subject closure and the validated kernel attestation, the
        # production residual gate drops the consumer-subject barrier, so this
        # exact fully closed fixture reaches SKIP. The key-purpose gate stays
        # the TEST gate here; no operator key or configuration is involved.
        with (
            mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")),
            mock.patch.object(os, "fork", side_effect=AssertionError("fork")),
        ):
            decision = decide_development_evidence(
                observe=observer, **self.common(residual_gate=production_residual_gate)
            )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        # Any open residual on top of the production gate: RUN, and the gate
        # was actually consulted (not a configuration refusal before it).
        consulted = []

        def open_gate(documents):
            consulted.append(documents)
            return production_residual_gate(documents) | {"open-residual"}

        decision = decide_development_evidence(
            observe=observer, **self.common(residual_gate=open_gate)
        )
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertTrue(consulted, decision.reason)

    def test_every_drift_misses(self) -> None:
        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        hint = self.write_hint(observer.last_key, production)
        original = hint.read_bytes()
        cases = {}
        # A changed roadmap coordinate after the producer read it.
        queue = self.root / BOUND_QUEUE
        before = queue.read_bytes()
        queue.write_bytes(before + b"\n")
        cases["data"] = decide_development_evidence(observe=observer, **self.common())
        queue.write_bytes(before)
        # A hint naming another pin, or garbage.
        os.chmod(hint, 0o600)
        hint.write_bytes(
            selection.selection_hint_bytes(
                observer.last_key,
                production.documents.pin.identity,
                production.documents.pin.identity,
            )
        )
        cases["plan"] = decide_development_evidence(observe=observer, **self.common())
        hint.write_bytes(b"{" * 4)
        cases["garbage"] = decide_development_evidence(
            observe=observer, **self.common()
        )
        hint.write_bytes(original)
        # A profile the review never listed.
        self.inputs.write(mediated_profile="unreviewed")
        cases["profile"] = decide_development_evidence(
            observe=observer, **self.common()
        )
        self.inputs.write(mediated_profile=MEDIATED_CONSUMER_PROFILES[0].name)
        for name, decision in cases.items():
            with self.subTest(case=name):
                self.assertIs(decision.action, DispatchAction.RUN, decision.reason)
        self.assertEqual(
            cases["profile"].reason,
            "development_evidence.mediated_selection:profile_unlisted",
        )
        # Drift between selection and the final check: never a SKIP.
        hits = []

        def rewrite(*_args, **_kwargs):
            queue.write_bytes(before + b"#")
            hits.append(1)
            return real(*_args, **_kwargs)

        real = selection.MediatedInputSelection.require_current
        with mock.patch.object(
            selection.MediatedInputSelection, "require_current", rewrite
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        queue.write_bytes(before)
        self.assertTrue(hits)
        self.assertIs(decision.action, DispatchAction.RUN)
        decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)


class ProductionHintWriterTests(_SignedFixture):
    """S4d item 5: the REAL producer writes the hint; SKIP stays safe."""

    def test_producer_publishes_the_hint_the_consumer_selects(self) -> None:
        production = self.produce()
        self.assertIsNotNone(production.selection)
        path = selection.selection_hint_path(
            self.inputs.index_root, production.selection
        )
        pin = production.documents.pin
        self.assertEqual(
            path.read_bytes(),
            selection.selection_hint_bytes(
                production.selection, pin.identity, pin_plan_identity(pin)
            ),
        )
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        observer = self.observer()
        with (
            mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")),
            mock.patch.object(os, "fork", side_effect=AssertionError("fork")),
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        # No fixture wrote a hint: the consumer's own K found the producer's.
        self.assertEqual(observer.last_key, production.selection)
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertEqual(decision.scheduled.receipt, production.documents.receipt)

    def test_production_gates_write_nothing_and_every_open_residual_runs(
        self,
    ) -> None:
        from literate_ai.contracts import mediated_consumer_closure as closure

        # Without the reviewed consumer-input closure the production gate
        # keeps the reuse barrier: nothing is written.
        unlisted = mock.patch.object(closure, "CONSUMER_INPUT_CLOSURES", ())
        unlisted.start()
        self.addCleanup(unlisted.stop)
        refused = produce_development_evidence(
            run_unit=BoundUnitBridge(
                self.root, toolchain=self.toolchain, mediation=True
            ).run_unit,
            revision=lambda root, deadline: "b" * 40,
            **self.common(residual_gate=production_residual_gate),
        )
        self.assertFalse(refused.published)
        self.assertEqual(refused.reason, "development_evidence.residual_open")
        self.assertIsNone(refused.selection)
        self.assertFalse((self.inputs.index_root / "selection").exists())
        # A real hint, entry and signed graph exist under the LISTED reviewed
        # closure, so the trust scope stays consistent and every gate below is
        # actually consulted (the closure list is folded into the mediated C;
        # patching it here would refuse before any gate, proving nothing).
        unlisted.stop()
        self.produce()
        observer = self.observer()
        for name, gate in {
            "one open residual": lambda _documents: frozenset({"one"}),
            "consumer subject only": lambda documents: (
                frozenset(documents.open_residuals)
                & {selection.CONSUMER_SUBJECT_RESIDUAL}
            ),
            "production plus an open residual": lambda documents: (
                production_residual_gate(documents) | {"open-residual"}
            ),
        }.items():
            with self.subTest(gate=name):
                consulted = []

                def recording(documents, gate=gate, consulted=consulted):
                    consulted.append(documents)
                    return gate(documents)

                decision = decide_development_evidence(
                    observe=observer, **self.common(residual_gate=recording)
                )
                self.assertIs(decision.action, DispatchAction.RUN)
                self.assertTrue(consulted, decision.reason)
                if name == "consumer subject only":
                    self.assertIn(
                        selection.CONSUMER_SUBJECT_RESIDUAL,
                        consulted[-1].open_residuals,
                    )
        documents = consulted[-1]
        # An UNLISTED profile keeps the consumer-subject barrier on the same
        # real documents (D71 applies to listed profiles only).
        with mock.patch.object(closure, "CONSUMER_INPUT_CLOSURES", ()):
            self.assertIn(
                selection.CONSUMER_SUBJECT_RESIDUAL,
                production_residual_gate(documents),
            )
        # D71 positive: the listed, fully closed profile under the production
        # residual gate reaches SKIP.
        decision = decide_development_evidence(
            observe=observer, **self.common(residual_gate=production_residual_gate)
        )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        # The same evidence with every residual closed by the TEST gate: SKIP.
        decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)

    def test_a_hint_without_its_entry_is_a_run(self) -> None:
        from literate_ai.adapters.development_evidence_store import StagedIndexEntry

        real = StagedIndexEntry.publish
        calls = []

        def entry_fails(staged):
            calls.append(staged._name)
            if len(calls) == 2:
                raise OSError("injected entry rename failure")
            return real(staged)

        with mock.patch.object(StagedIndexEntry, "publish", entry_fails):
            production = produce_development_evidence(
                run_unit=BoundUnitBridge(
                    self.root, toolchain=self.toolchain, mediation=True
                ).run_unit,
                revision=lambda root, deadline: "b" * 40,
                **self.common(),
            )
        self.assertFalse(production.published)
        self.assertEqual(len(calls), 2)
        observer = self.observer()
        decision = decide_development_evidence(observe=observer, **self.common())
        self.assertTrue(
            selection.selection_hint_path(
                self.inputs.index_root, observer.last_key
            ).exists()
        )
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(
            decision.reason, "development_evidence.mediated_selection:entry_missing"
        )

    def test_producer_key_refuses_documents_of_another_profile(self) -> None:
        from dataclasses import replace

        production = self.produce()
        documents = production.documents
        name = MEDIATED_CONSUMER_PROFILES[0].name
        self.assertEqual(
            selection.producer_selection_key(documents, name), production.selection
        )
        cases = {
            "profile_unlisted": (documents, "unreviewed"),
            "hint_target_profile_mismatch": (
                replace(documents, target=documents.consumer_contract),
                name,
            ),
            "hint_consumer_mismatch": (
                replace(documents, consumer_contract=documents.target),
                name,
            ),
            "hint_not_mediated": (
                replace(
                    documents,
                    subject_bytes=json.dumps(
                        {
                            key: value
                            for key, value in json.loads(
                                documents.subject_bytes
                            ).items()
                            if key != "mediation"
                        }
                    ).encode(),
                ),
                name,
            ),
        }
        for reason, (changed, profile) in cases.items():
            with self.subTest(reason=reason):
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    selection.producer_selection_key(changed, profile)
                self.assertEqual(
                    raised.exception.code,
                    f"development_evidence.mediated_selection:{reason}",
                )


class ConsumerSubjectBindingTests(_SignedFixture):
    """S4d item 3: every S field the consumer can establish is bound.

    The producer signs a self-consistent S whose claims differ from the
    consumer's own facts (pin, plan, graph and signatures all valid for that
    S). Without the binding such evidence reaches SKIP under the TEST gates;
    with it, each refuses before the pin is rebuilt.
    """

    def test_genuine_subject_is_bound_and_reaches_skip(self) -> None:
        production = self.produce()
        subject = json.loads(production.documents.subject_bytes)
        self.assertEqual(
            set(subject),
            {name.split(":")[0] for name in selection.SUBJECT_ESTABLISHED}
            | {
                "subject_observation",
                "modules",
                "subject_sections",
                # The genuine final witness closed kernel-provided-inputs.
                "kernel_inputs_closure",
            },
        )
        # Every built-in and frozen module the REAL child reported is in the
        # reviewed inventory of the pinned runtime.
        from literate_ai.contracts.mediated_consumer_inventory import (
            runtime_module_inventory,
        )

        inventory = runtime_module_inventory(self.runtime.name)
        for name, kind, _origin in subject["modules"]:
            if kind == "built-in":
                self.assertIn(name, inventory.builtin_modules)
            if kind == "frozen":
                self.assertIn(
                    name,
                    inventory.frozen_modules
                    + tuple(alias for alias, *_rest in inventory.frozen_aliases),
                )
        self.assertEqual(
            dict(self.runtime.shared_runtime_libraries)[inventory.libpython],
            inventory.libpython_digest,
        )
        decision = decide_development_evidence(observe=self.observer(), **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)

    def test_kernel_closure_needs_the_signed_attestation_for_this_p(self) -> None:
        # The genuine mediated S carries a valid attestation and no kernel
        # residual; the consumer keeps only its own residual.
        self.produce()
        seen = []

        def gate(documents):
            seen.append(documents.open_residuals)
            return frozenset()

        genuine = decide_development_evidence(
            observe=self.observer(), **self.common(residual_gate=gate)
        )
        self.assertIs(genuine.action, DispatchAction.SKIP, genuine.reason)
        self.assertNotIn("kernel-provided-inputs", seen[-1])
        self.assertIn(selection.CONSUMER_SUBJECT_RESIDUAL, seen[-1])
        # Signed S variants: attestation removed while the residual stays
        # dropped; attestation tampered (projection).
        cases = {
            "subject_residuals": lambda d: d.pop("kernel_inputs_closure"),
            "subject_kernel_closure:projection": lambda d: d[
                "kernel_inputs_closure"
            ].update(projection="sha256:" + "0" * 64),
            "subject_kernel_closure:enforced_profile": lambda d: d[
                "kernel_inputs_closure"
            ].update(enforced_profile="unchecked"),
        }
        # An unmediated S that still carries an attestation is refused by
        # the producer's own hint derivation before anything is published.
        unmediated = self.produce_with(
            lambda d: d.pop("mediation"), require_published=False
        )
        self.assertFalse(unmediated.published)
        self.assertEqual(
            unmediated.reason,
            "development_evidence.mediated_selection:hint_not_mediated",
        )
        for reason, change in cases.items():
            with self.subTest(reason=reason):
                self.assertTrue(self.produce_with(change).published)
                decision = decide_development_evidence(
                    observe=self.observer(), **self.common()
                )
                self.assertIsNot(decision.action, DispatchAction.SKIP)
                self.assertEqual(
                    decision.reason,
                    "development_evidence.mediated_selection:" + reason,
                )

    def test_every_established_field_is_refused_when_falsified(self) -> None:
        def closed_present(document):
            # The mediated policy closes this residual: S must omit it.
            for name in ("residuals", "open_residuals"):
                document[name] = sorted({*document[name], "unmapped-native-file-reads"})

        def extra_stdlib(document):
            document["modules"].append(["zzzz", "served-stdlib", "zzzz.py"])

        def stdlib_origin(document):
            for item in document["modules"]:
                if item[1] == "served-stdlib":
                    item[2] = "ast.py" if item[2] != "ast.py" else "bisect.py"
                    break

        def foreign_builtin(document):
            # Well-formed but not compiled into the pinned runtime.
            document["modules"].append(["zzzz_native", "built-in", None])
            document["modules"].sort(key=lambda item: item[0])

        def foreign_frozen(document):
            document["modules"].append(["zzzz_frozen", "frozen", None])
            document["modules"].sort(key=lambda item: item[0])

        def orphan_alias(document):
            # The reviewed alias without its frozen target.
            document["modules"] = [
                item for item in document["modules"] if item[0] != "_collections_abc"
            ]

        def builtin_as_frozen(document):
            for item in document["modules"]:
                if item[0] == "_io":
                    item[1] = "frozen"

        def unknown_kind(document):
            document["modules"].append(["zzzz", "SourceFileLoader", "/tmp/zzzz.py"])

        def builtin_origin(document):
            for item in document["modules"]:
                if item[1] == "built-in":
                    item[2] = "/tmp/x.so"
                    break

        def served_missing(document):
            document["modules"] = [
                item for item in document["modules"] if item[1] != "served"
            ]

        cases = {
            "subject_residuals:closed-present": closed_present,
            # Re-adding the attested-closed residual: open_residuals no longer
            # equals the attested derivation.
            "subject_residuals:open": lambda d: d.update(
                open_residuals=sorted({*d["open_residuals"], "kernel-provided-inputs"})
            ),
            "subject_runtime": lambda d: d["runtime"].update(version="3.15.1"),
            "subject_runtime:flags": lambda d: d["runtime"]["flags"].update(isolated=1),
            "subject_startup_archive": lambda d: d["startup_archive"][
                "modules"
            ].reverse(),
            "subject_modules:served-stdlib": extra_stdlib,
            "subject_modules:origin": stdlib_origin,
            "subject_modules:kind": unknown_kind,
            "subject_modules:built-in": builtin_origin,
            "subject_modules:foreign-builtin": foreign_builtin,
            "subject_modules:foreign-frozen": foreign_frozen,
            "subject_modules:builtin-as-frozen": builtin_as_frozen,
            "subject_modules:orphan-alias": orphan_alias,
            "subject_modules:served": served_missing,
            "subject_shape:complete": lambda d: d.update(complete=True),
            "subject_shape:extra": lambda d: d.update(extra=1),
        }
        expected = {
            "subject_residuals:closed-present": "subject_residuals",
            "subject_residuals:open": "subject_residuals",
            "subject_runtime": "subject_runtime",
            "subject_runtime:flags": "subject_runtime",
            "subject_startup_archive": "subject_startup_archive",
            "subject_modules:served-stdlib": "subject_modules:served-stdlib",
            "subject_modules:origin": "subject_modules:served-stdlib",
            "subject_modules:kind": "subject_modules:SourceFileLoader",
            "subject_modules:built-in": "subject_modules:built-in",
            "subject_modules:foreign-builtin": "subject_modules:built-in",
            "subject_modules:foreign-frozen": "subject_modules:frozen",
            "subject_modules:builtin-as-frozen": "subject_modules:frozen",
            "subject_modules:orphan-alias": "subject_modules:frozen",
            "subject_modules:served": "subject_modules:served",
            "subject_shape:complete": "subject_shape",
            "subject_shape:extra": "subject_shape",
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                production = self.produce_with(change)
                decision = decide_development_evidence(
                    observe=self.observer(), **self.common()
                )
                self.assertIsNot(decision.action, DispatchAction.SKIP)
                self.assertEqual(
                    decision.reason,
                    "development_evidence.mediated_selection:" + expected[name],
                )
                # The falsified evidence itself is otherwise complete and signed.
                self.assertTrue(production.published)


class KernelClosureAcceptanceTests(unittest.TestCase):
    """D70: only a VALID S1 attestation bound to the consumer's own P closes."""

    def setUp(self) -> None:
        from literate_ai.contracts import native_mediation as policy

        self.policy = policy
        self.section = {
            "policy": mediation.mediation_policy_identity(),
            "kernel_inputs": "sha256:" + "1" * 64,
            "projection": "sha256:" + "2" * 64,
        }
        self.attestation = {
            "schema": policy.KERNEL_INPUTS_CLOSURE_SCHEMA,
            "closed": [policy.KERNEL_INPUTS_RESIDUAL],
            "policy": self.section["policy"],
            "kernel_inputs": self.section["kernel_inputs"],
            "projection": self.section["projection"],
            "enforced_profile": "sha256:" + "3" * 64,
        }

    def refused(self, attestation, reason, section=None):
        with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
            selection._validated_kernel_closure(
                attestation, self.section if section is None else section
            )
        self.assertEqual(
            raised.exception.code,
            "development_evidence.mediated_selection:subject_kernel_closure:" + reason,
        )

    def test_a_valid_attestation_closes_exactly_the_kernel_residual(self) -> None:
        self.assertEqual(
            selection._validated_kernel_closure(self.attestation, self.section),
            "kernel-provided-inputs",
        )

    def test_each_tampered_field_is_refused_by_its_own_guard(self) -> None:
        other = "sha256:" + "0" * 64
        cases = {
            "schema": {"schema": "literate-ai/other@1"},
            "closed": {"closed": ["kernel-provided-inputs", "x"]},
            "policy": {"policy": other},
            "kernel_inputs": {"kernel_inputs": other},
            "projection": {"projection": other},
            "enforced_profile": {"enforced_profile": "not-a-digest"},
        }
        for reason, change in cases.items():
            with self.subTest(field=reason):
                self.refused({**self.attestation, **change}, reason)
        self.refused({**self.attestation, "extra": 1}, "shape")
        missing = dict(self.attestation)
        del missing["enforced_profile"]
        self.refused(missing, "shape")
        self.refused(["kernel-provided-inputs"], "shape")
        # P's own policy differing from the current policy is refused too.
        self.refused(
            {**self.attestation, "policy": other},
            "policy",
            section={**self.section, "policy": other},
        )

    def test_unbound_kernel_inputs_or_absent_s1_names_refuse(self) -> None:
        # An unbound input changes the policy identity, so the policy guard
        # refuses first; with the identity held, the unbound guard refuses.
        with mock.patch.object(self.policy, "UNBOUND_KERNEL_INPUTS", ("allocation",)):
            self.refused(self.attestation, "policy")
            with mock.patch.object(
                mediation,
                "mediation_policy_identity",
                return_value=self.section["policy"],
            ):
                self.refused(self.attestation, "unbound_kernel_inputs")
        saved = self.policy.KERNEL_INPUTS_CLOSURE_SCHEMA
        del self.policy.KERNEL_INPUTS_CLOSURE_SCHEMA
        try:
            self.refused(self.attestation, "policy_unavailable")
        finally:
            self.policy.KERNEL_INPUTS_CLOSURE_SCHEMA = saved


class ProductionGateTests(_SignedFixture):
    """D71: the REAL production gates, the private TEST key, end to end.

    The production residual and key-purpose gates (no injected gate) publish
    and SKIP only with every closure; each missing closure keeps a named
    residual and RUNs. No real operator key or configuration is used.
    """

    def production(self, **changes):
        from literate_ai.adapters import development_evidence as owner

        arguments = self.common(
            residual_gate=production_residual_gate,
            key_purpose_gate=owner.production_key_purpose_gate,
        )
        arguments.update(changes)
        return arguments

    def produce_production(self, **bridge):
        return produce_development_evidence(
            run_unit=BoundUnitBridge(
                self.root, toolchain=self.toolchain, **bridge
            ).run_unit,
            revision=lambda root, deadline: "b" * 40,
            **self.production(),
        )

    def test_production_gates_publish_and_skip_with_every_closure(self) -> None:
        production = self.produce_production(mediation=True)
        self.assertTrue(production.published, production.reason)
        self.assertIsNotNone(production.selection)
        decision = decide_development_evidence(
            observe=self.observer(), **self.production()
        )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertEqual(decision.scheduled.receipt, production.documents.receipt)

    def test_warm_production_skip_starts_no_process(self) -> None:
        # P2: the reviewed DIRECT-runtime record; the warm consumer under the
        # production gates reaches SKIP and starts no process of any kind.
        production = self.produce_production(mediation=True)
        self.assertTrue(production.published, production.reason)
        spawn = AssertionError("spawned")
        with (
            mock.patch.object(subprocess, "Popen", side_effect=spawn),
            mock.patch.object(os, "fork", side_effect=spawn),
            mock.patch.object(os, "posix_spawn", side_effect=spawn),
            mock.patch.object(os, "posix_spawnp", side_effect=spawn),
            mock.patch.object(os, "execv", side_effect=spawn),
            mock.patch.object(os, "execve", side_effect=spawn),
        ):
            decision = decide_development_evidence(
                observe=self.observer(), **self.production()
            )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)

    def test_an_old_launcher_producer_is_unknown(self) -> None:
        # A producer discovered through a virtual-env launcher records another
        # toolchain identity than the reviewed direct runtime: the consumer
        # refuses its subject section and RUNs.
        launcher = Path(sys.executable)
        if launcher == launcher.resolve(strict=True):
            self.skipTest("Unsupported: this interpreter is not behind a launcher")
        old = discover_python_toolchain({}, pinned_command=(str(launcher),))
        self.assertNotEqual(old.identity, self.toolchain.identity)
        production = produce_development_evidence(
            run_unit=BoundUnitBridge(self.root, toolchain=old, mediation=True).run_unit,
            revision=lambda root, deadline: "b" * 40,
            **self.production(),
        )
        self.assertTrue(production.published, production.reason)
        decision = decide_development_evidence(
            observe=self.observer(), **self.production()
        )
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(
            decision.reason,
            "development_evidence.mediated_selection:subject_sections:toolchain",
        )

    def test_each_missing_closure_keeps_its_residual_and_runs(self) -> None:
        from dataclasses import replace

        from literate_ai.adapters import development_evidence as owner
        from literate_ai.contracts import mediated_consumer_closure as closure

        production = self.produce_production(mediation=True)
        self.assertTrue(production.published, production.reason)
        seen = []

        def recording(documents):
            result = production_residual_gate(documents)
            seen.append((documents, result))
            return result

        decide_development_evidence(
            observe=self.observer(), **self.production(residual_gate=recording)
        )
        documents = seen[-1][0]
        reuse = owner.REUSE_RESIDUALS_PENDING_REVIEW
        native = frozenset(
            {
                "transient-loader-activity-between-snapshots",
                "unmapped-native-file-reads",
            }
        )
        cases = {
            "closure_missing": (
                replace(documents, mediated_subject=None),
                native | reuse,
            ),
            "kernel_open": (
                replace(
                    documents,
                    open_residuals=documents.open_residuals
                    | {"kernel-provided-inputs"},
                ),
                reuse | {"kernel-provided-inputs"},
            ),
            "target_other": (
                replace(documents, target=documents.consumer_contract),
                reuse,
            ),
        }
        for name, (changed, expected) in cases.items():
            with self.subTest(case=name):
                gate = production_residual_gate(changed)
                self.assertTrue(expected <= gate, gate)
        with mock.patch.object(closure, "CONSUMER_INPUT_CLOSURES", ()):
            self.assertTrue(reuse <= production_residual_gate(documents))
            seen.clear()
            decision = decide_development_evidence(
                observe=self.observer(), **self.production(residual_gate=recording)
            )
        # The closure policy is folded into the mediated C: changing it
        # invalidates the evidence before any gate is consulted.
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(seen, [])
        self.assertTrue(str(decision.reason).startswith("development_evidence."))
        # A closure that does not re-derive: the consumer issues none and
        # refuses before lookup, with the closure's own reason.
        with mock.patch.object(owner, "_closure_reason", return_value=("policy", None)):
            decision = decide_development_evidence(
                observe=self.observer(), **self.production(residual_gate=recording)
            )
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(
            decision.reason, "development_evidence.mediated_closure:policy"
        )
        self.assertIn(
            owner.MEDIATED_CLOSURE_INVALID_RESIDUAL,
            production_residual_gate(
                replace(
                    documents,
                    mediated_subject=replace(
                        documents.mediated_subject, policy="sha256:" + "0" * 64
                    ),
                )
            ),
        )
        # An unmediated producer under the production gates publishes nothing.
        unmediated = self.produce_production()
        self.assertFalse(unmediated.published)
        self.assertEqual(unmediated.reason, "development_evidence.residual_open")


class SubjectSectionsTests(_SignedFixture):
    """Item 3: the published sections recompute and bind subject_observation."""

    def test_payload_split_keeps_every_identity_byte_equal(self) -> None:
        import hashlib

        from literate_ai.adapters import roadmap_unit as unit

        def old_identity(sections):
            # The pre-split _subject_identity, verbatim.
            def encode(value):
                if isinstance(value, bytes):
                    return {"sha256": hashlib.sha256(value).hexdigest()}
                if isinstance(value, tuple):
                    return [encode(item) for item in value]
                if hasattr(value, "__dataclass_fields__"):
                    return {
                        name: encode(getattr(value, name))
                        for name in value.__dataclass_fields__
                    }
                return value

            payload = json.dumps(
                {
                    "schema": "literate-ai/python-execution-subject-observation@1",
                    "sections": [[name, encode(value)] for name, value in sections],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            return f"sha256:{hashlib.sha256(payload).hexdigest()}"

        seen = {}
        real = unit._bound_document_set

        def capture(state):
            seen[bool(state.mediation)] = (state.final.subject, real(state))
            return seen[bool(state.mediation)][1]

        with mock.patch.object(unit, "_bound_document_set", capture):
            for mediated in (False, True):
                run_bound_roadmap_unit(
                    bound_project_files(self.base / f"split-{mediated}"),
                    toolchain=self.toolchain,
                    mediation=mediated,
                )
        for mediated in (False, True):
            with self.subTest(mediated=mediated):
                subject, built = seen[mediated]
                sections = subject._sections()
                self.assertEqual(subject.observation_identity, old_identity(sections))
                self.assertEqual(
                    python_builder.subject_observation_identity(
                        python_builder.subject_observation_payload(sections)
                    ),
                    old_identity(sections),
                )
                document = json.loads(built.documents["S"])
                # Mediated only: the unmediated S carries no sections.
                self.assertEqual("subject_sections" in document, mediated)
                if mediated:
                    self.assertEqual(
                        python_builder.subject_observation_identity(
                            document["subject_sections"]
                        ),
                        document["subject_observation"],
                    )

    def test_every_section_is_bound_against_self_consistent_falsification(
        self,
    ) -> None:
        def rehash(document):
            document["subject_observation"] = (
                python_builder.subject_observation_identity(
                    document["subject_sections"]
                )
            )

        def section(name, change, *, consistent=True):
            def apply(document):
                sections = dict(document["subject_sections"]["sections"])
                sections[name] = change(sections[name])
                document["subject_sections"]["sections"] = [
                    [key, sections[key]]
                    for key, _value in document["subject_sections"]["sections"]
                ]
                if consistent:
                    rehash(document)

            return apply

        def image_digest(mediated):
            mediated["images"][0][1] = "sha256:" + "0" * 64
            return mediated

        def foreign_history(mediated):
            mediated["history"] = sorted([*mediated["history"], "/zzzz/libx.so"])
            return mediated

        def launch(mediated):
            mediated["launch"] = "sha256:" + "0" * 64
            return mediated

        def facts(values):
            return [[k, "'0.0.0'" if k == "version" else v] for k, v in values]

        def imports(values):
            return sorted([*values, ["zzzz_native", "BuiltinImporter"]])

        cases = {
            "observation": section(
                "flags", lambda value: [*value, "-X"], consistent=False
            ),
            "flags": section("flags", lambda value: [*value, "-X"]),
            "runtime-facts": section("runtime-facts", facts),
            "toolchain": section("toolchain", lambda _v: "sha256:" + "0" * 64),
            "import-system-modules": section("import-system-modules", imports),
            "mediation.images": section("mediation", image_digest),
            "mediation.history": section("mediation", foreign_history),
            "mediation.launch": section("mediation", launch),
            "bytecode-cache": section("bytecode-cache", lambda _v: "unobserved"),
            "data-mappings": section("data-mappings", lambda _v: [["/x", 1, 2]]),
            "interpreter-configuration": section(
                "interpreter-configuration",
                lambda value: [{**value[0], "content": "x"}, value[1]],
            ),
        }
        expected = {
            "observation": "subject_sections:observation",
            "mediation.history": "subject_sections:mediation.images",
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                production = self.produce_with(change)
                self.assertTrue(production.published)
                decision = decide_development_evidence(
                    observe=self.observer(), **self.common()
                )
                self.assertIsNot(decision.action, DispatchAction.SKIP)
                self.assertEqual(
                    decision.reason,
                    "development_evidence.mediated_selection:"
                    + expected.get(name, f"subject_sections:{name}"),
                )


class MediatedNativeGateTests(_SignedFixture):
    """D61: the native residuals leave the production gate only per subject.

    Only for a mediated S with a matching reviewed closure; every other open
    residual (kernel-provided-inputs, consumer-subject-not-observed) stays,
    so the production gates still MISS.
    """

    NATIVE = frozenset(
        {"transient-loader-activity-between-snapshots", "unmapped-native-file-reads"}
    )
    # On the S1 union the genuine witness closes kernel-provided-inputs (D70)
    # and the reviewed consumer-input closure (D71) closes the consumer
    # residual, so the genuine production gate is EMPTY.
    OTHERS = frozenset({selection.CONSUMER_SUBJECT_RESIDUAL})
    KERNEL = "kernel-provided-inputs"

    def consumer_documents(self):
        seen = []

        def gate(documents):
            seen.append(documents)
            return frozenset()

        decision = decide_development_evidence(
            observe=self.observer(), **self.common(residual_gate=gate)
        )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        return seen[-1]

    def test_consumer_closure_removes_exactly_the_native_residuals(self) -> None:
        from literate_ai.adapters import development_evidence as owner

        production = self.produce()
        documents = self.consumer_documents()
        closure = documents.mediated_subject
        self.assertIsNotNone(closure)
        self.assertEqual(closure.issuer, "consumer-rebuild")
        gate = production_residual_gate(documents)
        self.assertFalse(gate & self.NATIVE)
        self.assertNotIn(self.KERNEL, gate)
        self.assertEqual(gate, frozenset())
        # D71: with every closure, the production gates SKIP.
        decision = decide_development_evidence(
            observe=self.observer(),
            **self.common(
                residual_gate=production_residual_gate,
                key_purpose_gate=owner.production_key_purpose_gate,
            ),
        )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        # Were ONLY the other residuals closed, the production native gate
        # would no longer force RUN for this mediated subject.
        decision = decide_development_evidence(
            observe=self.observer(),
            **self.common(
                residual_gate=production_residual_gate,
                key_purpose_gate=owner.production_key_purpose_gate,
            ),
        )
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        # The REAL mediated producer (bridge) attached the witnessed closure.
        produced = production.documents.mediated_subject
        self.assertIsNotNone(produced)
        self.assertEqual(produced.issuer, "producer-witness")
        # Producer side: every native and the kernel residual closed by the
        # witness, and the profile's consumer-input closure applies.
        self.assertEqual(production_residual_gate(production.documents), frozenset())

    def test_real_producer_attaches_a_closure_only_with_a_live_witness(self) -> None:
        # The bridge's own authority must verify the final child's live
        # witness; with a refused witness the native residuals stay and the
        # same otherwise-empty gate refuses publication.
        def produce():
            return produce_development_evidence(
                run_unit=BoundUnitBridge(
                    self.root, toolchain=self.toolchain, mediation=True
                ).run_unit,
                revision=lambda root, deadline: "b" * 40,
                **self.common(residual_gate=production_residual_gate),
            )

        real = mediation.MediationAuthority.verify
        refused = []

        def dead(authority, witness, observation):
            # The bound run's own final checks still see the live witness;
            # only the closure issuance (called with S's observation) is dead.
            result = real(authority, witness, observation)
            if any(
                frame.f_code.co_name == "issue_witnessed_subject_closure"
                for frame in _frames()
            ):
                refused.append(observation)
                return False
            return result

        with mock.patch.object(mediation.MediationAuthority, "verify", dead):
            production = produce()
        self.assertTrue(refused)
        self.assertFalse(production.published)
        self.assertEqual(production.reason, "development_evidence.residual_open")
        self.assertIsNone(production.documents.mediated_subject)
        production = produce()
        self.assertTrue(production.published, production.reason)
        self.assertEqual(
            production.documents.mediated_subject.issuer, "producer-witness"
        )

    def test_production_skip_needs_every_residual_closed(self) -> None:
        # The production gate functions, with ONLY the named non-native
        # residuals removed: SKIP. Leaving any one residual open, or dropping
        # the per-subject closure, refuses (RUN).
        from dataclasses import replace

        from literate_ai.adapters import development_evidence as owner

        self.produce()

        def decide(gate):
            return decide_development_evidence(
                observe=self.observer(),
                **self.common(
                    residual_gate=gate,
                    key_purpose_gate=owner.production_key_purpose_gate,
                ),
            )

        positive = decide(production_residual_gate)
        self.assertIs(positive.action, DispatchAction.SKIP, positive.reason)

        def leaving(name):
            def gate(documents):
                return production_residual_gate(documents) | {name}

            return gate

        for left in sorted(self.OTHERS | self.NATIVE | {self.KERNEL}):
            with self.subTest(open=left):
                self.assertIs(decide(leaving(left)).action, DispatchAction.RUN)
        unclosed = decide(
            lambda d: production_residual_gate(replace(d, mediated_subject=None))
        )
        self.assertIs(unclosed.action, DispatchAction.RUN)

    def test_a_mismatched_closure_keeps_every_native_residual(self) -> None:
        from dataclasses import replace

        from literate_ai.adapters import development_evidence as owner

        self.produce()
        documents = self.consumer_documents()
        closure = documents.mediated_subject
        invalid = owner.MEDIATED_CLOSURE_INVALID_RESIDUAL
        cases = {
            "projection": replace(closure, projection="sha256:" + "0" * 64),
            "policy": replace(closure, policy="sha256:" + "0" * 64),
            "subject": replace(closure, subject="sha256:" + "0" * 64),
            "closed": replace(
                closure, closed=closure.closed | {"kernel-provided-inputs"}
            ),
            "issuer": replace(closure, issuer="anyone"),
            "untyped": object(),
        }
        for name, changed in cases.items():
            with self.subTest(case=name):
                gate = production_residual_gate(
                    replace(documents, mediated_subject=changed)
                )
                self.assertTrue(self.NATIVE | {invalid} <= gate)
        # Policy drift after issuance: the gate re-derives the CURRENT policy.
        with mock.patch.object(
            mediation, "mediation_policy_identity", return_value="sha256:" + "1" * 64
        ):
            self.assertIn(invalid, production_residual_gate(documents))
        with self.assertRaises(TypeError):
            owner.MediatedSubjectClosure(
                "consumer-rebuild", "s", "p", "q", frozenset(), object()
            )

    def test_closure_is_refused_for_unmediated_or_unwitnessed_subjects(self) -> None:
        from dataclasses import replace

        from literate_ai.adapters import development_evidence as owner
        from literate_ai.contracts.identity import canonical_json_bytes

        production = self.produce()
        documents = production.documents
        subject = json.loads(documents.subject_bytes)
        unmediated = replace(
            documents,
            subject_bytes=canonical_json_bytes(
                {key: value for key, value in subject.items() if key != "mediation"}
            ),
        )
        with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
            owner.issue_consumer_subject_closure(
                unmediated, projection=subject["mediation"]["projection"]
            )
        self.assertEqual(
            raised.exception.code,
            "development_evidence.mediated_closure:not_mediated",
        )
        with self.assertRaises(DevelopmentEvidenceUnknown):
            owner.issue_consumer_subject_closure(
                documents, projection="sha256:" + "0" * 64
            )
        # Producer: the authority must verify the live witness for exactly S's
        # subject observation; only an exact True is accepted (LABELLED
        # authority stub; the real bridge path is tested above).
        calls = []

        class Authority:
            def __init__(self, answer):
                self.answer = answer

            def verify(self, witness, observation):
                calls.append((witness, observation))
                return self.answer

        for answer in (False, None, 1):
            with self.subTest(answer=answer):
                with self.assertRaises(DevelopmentEvidenceUnknown):
                    owner.issue_witnessed_subject_closure(
                        documents, authority=Authority(answer), witness="w"
                    )
        witnessed = owner.issue_witnessed_subject_closure(
            documents, authority=Authority(True), witness="w"
        )
        self.assertEqual(calls[-1], ("w", subject["subject_observation"]))
        self.assertEqual(witnessed.mediated_subject.issuer, "producer-witness")
        self.assertFalse(production_residual_gate(witnessed) & self.NATIVE)
        # Witnessed, kernel attested and the profile's closure: empty gate.
        self.assertEqual(production_residual_gate(witnessed), frozenset())


class PreflightTripwireTests(_SignedFixture):
    """A malformed candidate manifest refuses before ANY candidate-selected read."""

    def test_no_selected_read_before_the_complete_preflight(self) -> None:
        import hashlib
        from dataclasses import replace

        from literate_ai.adapters.development_evidence_store import (
            DevelopmentEvidenceIndexEntry,
            commit_evidence_objects,
            read_index_entry,
        )
        from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
        from literate_ai.contracts.blobs import BlobRef
        from literate_ai.contracts.identity import canonical_json_bytes
        from literate_ai.projects import PinnedInputClosure

        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        self.write_hint(observer.last_key, production)
        pin = production.documents.pin
        plan = pin_plan_identity(pin)
        entry = DevelopmentEvidenceIndexEntry.from_bytes(
            read_index_entry(self.inputs.index_root, pin.identity, plan)
        )
        store = FileSystemEvidenceStore(self.inputs.store_root)
        original = store.get_bytes(entry.object_map["manifests"])
        entry_path = (
            self.inputs.index_root / pin.identity.digest / (plan.digest + ".json")
        )
        selected = []
        real_pin, real_absent = PinnedInputClosure.pin, PinnedInputClosure.pin_absent
        candidate = ("roadmap:", "layout:", "stdlib:")

        def pin_spy(closure, path, *, boundary, label, **kwargs):
            if label.startswith(candidate):
                selected.append(label)
            return real_pin(closure, path, boundary=boundary, label=label, **kwargs)

        def absent_spy(closure, path, *, boundary, label):
            if label.startswith(candidate):
                selected.append(label)
            return real_absent(closure, path, boundary=boundary, label=label)

        edits = {
            "identity": lambda d: d.update(identity="sha256:" + "f" * 64),
            "file_count": lambda d: d.update(file_count=999),
            "total_bytes": lambda d: d.update(total_bytes=-1),
            "label": lambda d: d["inputs"][0].update(labels=["roadmap:" + "x" * 1017]),
        }
        for name, edit in edits.items():
            with self.subTest(field=name):
                manifest = json.loads(original)
                edit(manifest["data"])
                content = canonical_json_bytes(manifest)
                reference = BlobRef(
                    hashlib.sha256(content).hexdigest(),
                    len(content),
                    media_type=entry.object_map["manifests"].media_type,
                )
                commit_evidence_objects(self.inputs.store_root, ((reference, content),))
                objects = tuple(
                    (role, reference if role == "manifests" else ref)
                    for role, ref in entry.objects
                )
                os.chmod(entry_path, 0o600)
                write_private(entry_path, replace(entry, objects=objects).to_bytes())
                selected.clear()
                with (
                    mock.patch.object(PinnedInputClosure, "pin", pin_spy),
                    mock.patch.object(PinnedInputClosure, "pin_absent", absent_spy),
                ):
                    decision = decide_development_evidence(
                        observe=observer, **self.common()
                    )
                self.assertIs(decision.action, DispatchAction.RUN)
                self.assertEqual(selected, [], decision.reason)
                self.assertTrue(
                    decision.reason.startswith(
                        "development_evidence.mediated_selection:closure_"
                    ),
                    decision.reason,
                )
        # The genuine entry again: the replay does read, and SKIP is reached.
        write_private(entry_path, entry.to_bytes())
        selected.clear()
        with (
            mock.patch.object(PinnedInputClosure, "pin", pin_spy),
            mock.patch.object(PinnedInputClosure, "pin_absent", absent_spy),
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertTrue(selected)


class LegacyAndBoundsTests(_SignedFixture):
    """An old producer's S (no projection) and an oversized object both miss."""

    def entry(self):
        import hashlib

        from literate_ai.adapters.development_evidence_store import (
            DevelopmentEvidenceIndexEntry,
            commit_evidence_objects,
            read_index_entry,
        )
        from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
        from literate_ai.contracts.blobs import BlobRef

        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        self.write_hint(observer.last_key, production)
        pin = production.documents.pin
        plan = pin_plan_identity(pin)
        entry = DevelopmentEvidenceIndexEntry.from_bytes(
            read_index_entry(self.inputs.index_root, pin.identity, plan)
        )
        path = self.inputs.index_root / pin.identity.digest / (plan.digest + ".json")
        store = FileSystemEvidenceStore(self.inputs.store_root)

        def swap(role, reference=None, content=None):
            from dataclasses import replace

            if content is not None:
                reference = BlobRef(
                    hashlib.sha256(content).hexdigest(),
                    len(content),
                    media_type=entry.object_map[role].media_type,
                )
                commit_evidence_objects(self.inputs.store_root, ((reference, content),))
            objects = tuple(
                (name, reference if name == role else ref)
                for name, ref in entry.objects
            )
            os.chmod(path, 0o600)
            write_private(path, replace(entry, objects=objects).to_bytes())

        return observer, entry, store, swap

    def test_subject_without_projection_is_refused(self) -> None:
        from literate_ai.contracts.identity import canonical_json_bytes

        observer, entry, store, swap = self.entry()
        subject = json.loads(store.get_bytes(entry.object_map["observation"]))
        del subject["mediation"]["projection"]
        swap("observation", content=canonical_json_bytes(subject))
        decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(
            decision.reason,
            "development_evidence.mediated_selection:projection_missing",
        )

    def test_unmediated_subject_carrying_an_attestation_is_refused(self) -> None:
        # D70: an UNTRUSTED candidate S blob without a mediation section but
        # still carrying a kernel_inputs_closure; the producer would never
        # publish it (hint_not_mediated), so it is swapped in as a hint.
        from literate_ai.contracts.identity import canonical_json_bytes

        observer, entry, store, swap = self.entry()
        subject = json.loads(store.get_bytes(entry.object_map["observation"]))
        self.assertIn("kernel_inputs_closure", subject)
        del subject["mediation"]
        swap("observation", content=canonical_json_bytes(subject))
        decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(
            decision.reason,
            "development_evidence.mediated_selection:projection_missing",
        )

    def test_oversized_object_is_refused_before_any_fetch(self) -> None:
        from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
        from literate_ai.contracts.blobs import BlobRef

        observer, entry, _store, swap = self.entry()
        original = entry.object_map["observation"]
        swap(
            "observation",
            reference=BlobRef(
                original.digest,
                selection.MAXIMUM_SUBJECT_BYTES + 1,
                media_type=original.media_type,
            ),
        )
        fetched = []
        real = FileSystemEvidenceStore.get_bytes

        def spy(store, reference):
            fetched.append(reference.size)
            return real(store, reference)

        with mock.patch.object(FileSystemEvidenceStore, "get_bytes", spy):
            decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertEqual(
            decision.reason,
            "development_evidence.mediated_selection:object_size:observation",
        )
        self.assertNotIn(selection.MAXIMUM_SUBJECT_BYTES + 1, fetched)


# --- The kernel-enforced zero-spawn proof ------------------------------------

_HARNESS = textwrap.dedent(
    r"""
    import ctypes, json, os, struct, sys
    spec = json.loads(sys.argv[1])
    with open("/proc/self/status") as status:
        threads = [l for l in status.read().splitlines() if l.startswith("Threads:")]
    if threads != ["Threads:\t1"]:
        print("NOT-SINGLE-TASK", threads, flush=True)
        os._exit(3)
    libc = ctypes.CDLL(None, use_errno=True)
    L = ctypes.c_long
    if spec["filter"]:
        # KILL_PROCESS on clone, clone3, execve, execveat; foreign ABI killed.
        program = [
            (0x20, 0, 0, 4), (0x15, 1, 0, 0xC00000B7), (0x06, 0, 0, 0x80000000),
            (0x20, 0, 0, 0),
            (0x15, 4, 0, 220), (0x15, 3, 0, 435), (0x15, 2, 0, 221), (0x15, 1, 0, 281),
            (0x06, 0, 0, 0x7FFF0000), (0x06, 0, 0, 0x80000000),
        ]
        raw = b"".join(struct.pack("<HBBI", *item) for item in program)
        buffer = ctypes.create_string_buffer(raw, len(raw))
        class P(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
        fp = P(len(program), ctypes.addressof(buffer))
        if libc.prctl(L(38), L(1), L(0), L(0), L(0)) != 0:
            print("NO-NEW-PRIVS-UNAVAILABLE", flush=True)
            os._exit(4)
        if libc.syscall(L(277), L(1), L(0), ctypes.byref(fp)) != 0:
            print("SECCOMP-UNAVAILABLE", flush=True)
            os._exit(4)
        print("FILTER-READY", flush=True)
    else:
        print("NO-FILTER", flush=True)
    sys.path[:0] = spec["path"]
    os.environ.update(spec["environment"])
    action = spec["action"]

    def reap(pid):
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status) == 0

    if action == "raw-clone":
        pid = libc.syscall(L(220), L(17), L(0), L(0), L(0), L(0))
        if pid == 0:
            os._exit(0)
        ok = pid > 0 and reap(pid)
    elif action == "raw-clone3":
        args = struct.pack("<8Q", 0, 0, 0, 0, 17, 0, 0, 0)
        block = ctypes.create_string_buffer(args, len(args))
        pid = libc.syscall(L(435), block, L(len(args)))
        if pid == 0:
            os._exit(0)
        ok = pid > 0 and reap(pid)
    elif action in ("raw-execve", "raw-execveat"):
        path = ctypes.c_char_p(b"/bin/true")
        argv = (ctypes.c_char_p * 2)(b"true", None)
        envp = (ctypes.c_char_p * 1)(None)
        if action == "raw-execve":
            libc.syscall(L(221), path, argv, envp)
        else:
            libc.syscall(L(281), L(-100), path, argv, envp, L(0))
        ok = False
    elif action == "fork":
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        ok = reap(pid)
    elif action == "posix-spawn":
        ok = reap(os.posix_spawn("/bin/true", ["true"], {}))
    elif action == "subprocess":
        import subprocess
        ok = subprocess.run(["/bin/true"]).returncode == 0
    elif action == "thread":
        import threading
        done = []
        worker = threading.Thread(target=lambda: done.append(1))
        worker.start()
        worker.join()
        ok = done == [1]
    elif action == "toolchain-probe":
        from literate_ai.adapters.builders import discover_python_toolchain
        ok = discover_python_toolchain({}, pinned_command=(spec["python"],)) is not None
    elif action == "canary":
        import time
        from literate_ai.adapters import native_mediation as m
        # The canary launcher itself: mediation_support would refuse first in
        # an already filtered process, before attempting any spawn.
        ok = m._run_canary(spec["python"], time.monotonic() + 60) is None
    elif action == "mediated-runner":
        from literate_ai.adapters.builders import discover_python_toolchain
        from literate_ai.adapters.roadmap_unit import run_bound_roadmap_unit
        toolchain = discover_python_toolchain({}, pinned_command=(spec["python"],))
        ok = run_bound_roadmap_unit(spec["root"], toolchain=toolchain,
                                    mediation=True).pin_identity is not None
    elif action == "consumer":
        from unittest import mock
        from literate_ai.adapters import development_evidence_configuration as c
        from literate_ai.adapters.development_evidence import (
            decide_development_evidence, production_residual_gate)
        from literate_ai.adapters.mediated_input_selection import MediatedInputObserver
        from literate_ai.adapters.user_paths import UserPaths
        gate = (lambda _v: frozenset())
        residual = {
            "production": production_residual_gate,
            "open": lambda v: production_residual_gate(v) | {"open-residual"},
        }.get(spec["gates"], gate)
        paths = UserPaths(spec["config_root"], spec["state_root"])
        with mock.patch.object(c, "resolve_user_paths", return_value=paths):
            decision = decide_development_evidence(
                project_id=spec["project_id"], project_root=spec["root"],
                configuration_path=spec["configuration"],
                observe=MediatedInputObserver(spec["root"],
                                              configuration_path=spec["configuration"]),
                residual_gate=residual, key_purpose_gate=gate)
        print("DECISION", decision.action.value, decision.reason, flush=True)
        ok = True
    else:
        print("UNKNOWN-ACTION", flush=True)
        os._exit(5)
    print("OK" if ok else "FAILED", flush=True)
    os._exit(0 if ok else 6)
    """
)

_CONTROLS = (
    "raw-clone",
    "raw-clone3",
    "raw-execve",
    "raw-execveat",
    "fork",
    "posix-spawn",
    "subprocess",
    "thread",
    "toolchain-probe",
    "canary",
    "mediated-runner",
)


class KernelZeroSpawnProofTests(_SignedFixture):
    def harness(self, action: str, *, filtered: bool, **extra):
        spec = {
            "filter": filtered,
            "action": action,
            "path": [str(REPOSITORY), *[item for item in sys.path if item]],
            "environment": {
                "TMPDIR": os.environ.get("TMPDIR", tempfile.gettempdir()),
                "HOME": os.environ.get("HOME", "/"),
            },
            "python": sys.executable,
            "root": str(self.root),
            "project_id": self.inputs.project_id,
            "configuration": str(self.inputs.path),
            "config_root": str(self.inputs.config_root),
            "state_root": str(self.inputs.state_root),
            **extra,
        }
        return subprocess.run(
            [sys.executable, "-I", "-S", "-c", _HARNESS, json.dumps(spec)],
            capture_output=True,
            text=True,
            timeout=600,
        )

    def require_filter(self) -> None:
        probe = self.harness("thread", filtered=True)
        if "SECCOMP-UNAVAILABLE" in probe.stdout or "NO-NEW-PRIVS" in probe.stdout:
            self.skipTest("Unsupported: seccomp filter unavailable")

    def test_each_control_works_unfiltered_and_dies_of_sigsys_filtered(self) -> None:
        self.require_filter()
        for action in _CONTROLS:
            with self.subTest(action=action, filtered=False):
                baseline = self.harness(action, filtered=False)
                if action.startswith("raw-exec"):
                    # A successful exec replaces the harness with /bin/true.
                    self.assertEqual(baseline.returncode, 0, baseline.stderr)
                    self.assertNotIn("FAILED", baseline.stdout)
                else:
                    self.assertEqual(
                        (baseline.returncode, baseline.stdout.split()[-1]),
                        (0, "OK"),
                        baseline.stdout + baseline.stderr,
                    )
            with self.subTest(action=action, filtered=True):
                blocked = self.harness(action, filtered=True)
                self.assertEqual(blocked.stdout.splitlines()[0], "FILTER-READY")
                self.assertEqual(
                    blocked.returncode,
                    -signal.SIGSYS,
                    blocked.stdout + blocked.stderr[-2000:],
                )
                self.assertNotIn("OK", blocked.stdout.split())
                self.assertNotIn("DECISION", blocked.stdout)

    def test_full_signed_consumer_completes_under_the_filter(self) -> None:
        self.require_filter()
        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        self.write_hint(observer.last_key, production)
        hit = self.harness("consumer", filtered=True, gates="test")
        self.assertEqual(hit.returncode, 0, hit.stdout + hit.stderr[-3000:])
        lines = hit.stdout.splitlines()
        self.assertEqual(lines[0], "FILTER-READY")
        self.assertIn("DECISION skip None", lines)
        # D71 positive under the SAME filter: the listed, fully closed profile
        # reaches SKIP through the production residual gate.
        closed = self.harness("consumer", filtered=True, gates="production")
        self.assertEqual(closed.returncode, 0, closed.stdout + closed.stderr[-3000:])
        self.assertEqual(closed.stdout.splitlines()[0], "FILTER-READY")
        self.assertIn("DECISION skip None", closed.stdout.splitlines())
        # Any open residual on top of it: RUN, under the same filter.
        miss = self.harness("consumer", filtered=True, gates="open")
        self.assertEqual(miss.returncode, 0, miss.stdout + miss.stderr[-3000:])
        self.assertTrue(
            any(line.startswith("DECISION run") for line in miss.stdout.splitlines()),
            miss.stdout,
        )


if __name__ == "__main__":
    unittest.main()


class ConsumerInputClosurePolicyTests(unittest.TestCase):
    """D71 policy binding (cheap, no fixture): identity and unbound inputs."""

    SECTION = {
        "policy": "sha256:" + "1" * 64,
        "namespace": "sha256:" + "2" * 64,
        "launch": "sha256:" + "3" * 64,
        "kernel_inputs": "sha256:" + "4" * 64,
        "runtime_namespace": "sha256:" + "5" * 64,
        "projection": "sha256:" + "6" * 64,
    }

    def test_closure_and_inventory_policy_change_the_mediated_c_only(self) -> None:
        from dataclasses import replace

        from literate_ai.adapters.roadmap_unit import (
            roadmap_bound_unit_consumer_identity as consumer,
        )
        from literate_ai.contracts import mediated_consumer_closure as closure
        from literate_ai.contracts import mediated_consumer_inventory as inventory

        mediated = consumer(mediation=self.SECTION)
        unmediated = consumer()
        changed_closure = (
            replace(
                closure.CONSUMER_INPUT_CLOSURES[0],
                not_claimed=(*closure.CONSUMER_INPUT_CLOSURES[0].not_claimed, "x"),
            ),
        )
        changed_inventory = (
            replace(
                inventory.RUNTIME_MODULE_INVENTORIES[0],
                frozen_aliases=inventory.RUNTIME_MODULE_INVENTORIES[0].frozen_aliases[
                    1:
                ],
            ),
        )
        for name, module, value in (
            ("closure", closure, ("CONSUMER_INPUT_CLOSURES", changed_closure)),
            ("inventory", inventory, ("RUNTIME_MODULE_INVENTORIES", changed_inventory)),
        ):
            with self.subTest(policy=name):
                with mock.patch.object(module, value[0], value[1]):
                    self.assertNotEqual(consumer(mediation=self.SECTION), mediated)
                    self.assertEqual(consumer(), unmediated)

    def test_an_unbound_execution_input_keeps_the_barrier(self) -> None:
        from dataclasses import replace
        from types import SimpleNamespace

        from literate_ai.adapters import development_evidence as owner
        from literate_ai.adapters.roadmap_unit import (
            roadmap_bound_unit_consumer_identity,
            roadmap_mediated_profile_target_identity,
        )
        from literate_ai.contracts import mediated_consumer_closure as closure
        from literate_ai.contracts.roadmap_unit import (
            SUPPORTED_RUNTIMES,
            mediated_consumer_profile,
        )

        record = closure.CONSUMER_INPUT_CLOSURES[0]
        profile = mediated_consumer_profile(record.profile)
        (runtime,) = [
            item for item in SUPPORTED_RUNTIMES if item.name == profile.runtime
        ]
        documents = SimpleNamespace(
            open_residuals=frozenset(),
            consumer_contract=roadmap_bound_unit_consumer_identity(
                mediation=self.SECTION
            ),
            target=roadmap_mediated_profile_target_identity(runtime),
            mediated_subject=SimpleNamespace(
                closed=owner.NATIVE_RESIDUALS_PENDING_REVIEW
            ),
        )
        with mock.patch.object(owner, "_closure_valid", return_value=True):
            self.assertEqual(owner.production_residual_gate(documents), frozenset())
            unbound = (replace(record, unbound_execution_inputs=(("x-input", "why"),)),)
            with mock.patch.object(closure, "CONSUMER_INPUT_CLOSURES", unbound):
                gate = owner.production_residual_gate(documents)
        self.assertIn("consumer-input-unbound:x-input", gate)
        self.assertTrue(owner.REUSE_RESIDUALS_PENDING_REVIEW <= gate)

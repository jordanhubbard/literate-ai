"""Mediated bound roadmap unit (TEST-CACHE-001 S4d-2b): the same child under mediation.

The S1 same-child observation, the S1b sealed archive, the S4a bound unit and
the S4b runtime inventory run under native-input mediation (ADR 0079). Every
result stays Unknown: publication is disabled and the S4c gate keeps its own
pending residuals. The mediation residual ``kernel-provided-inputs`` is added
and removed only by the reviewed mediated-only closure, through the final
child's live, complete witness. The unmediated bound runner is the parity
oracle.

Executing classes need Linux aarch64, every mediation kernel feature, sealed
memfds and the reviewed Homebrew 3.15.2 runtime; elsewhere they skip, which is
the Unknown path, never an unmediated run.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import native_mediation as mediation
from literate_ai.adapters import roadmap_unit as runner
from literate_ai.adapters.builders import discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder
from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.adapters.roadmap_runtime import (
    RuntimeInputsUnknown,
    mediated_namespace_identity,
    require_runtime_namespace,
    runtime_namespace_specs,
    select_supported_runtime,
)
from literate_ai.adapters.roadmap_unit import (
    OuterPassRefused,
    canonical_roadmap_outcome,
    outer_observation_pass,
    run_bound_roadmap_unit,
)
from literate_ai.contracts import native_mediation as policy
from literate_ai.contracts.roadmap_unit import (
    CONSTRUCTED_ENVIRONMENT,
    INTERPRETER_FLAGS,
    MEDIATED_RUNTIME_NAMESPACES,
    REQUIRED_OPEN_RESIDUALS,
    STARTUP_ARCHIVE_MODULES,
    SUPPORTED_RUNTIMES,
    mediated_runtime_namespace,
    runtime_loader_inputs,
    supported_runtime_identity,
)

REPOSITORY = Path(__file__).resolve().parents[2]
RUNTIME = SUPPORTED_RUNTIMES[0]
_QUEUE = "docs/roadmap/active-work.md"
_POLICY = "literate.release.json"
_CHILD = (
    "import sys\n"
    "d = sys.stdin.buffer.readline()\n"
    "sys.stdout.write('R:%d\\n' % len(d)); sys.stdout.flush()\n"
    "sys.stdin.buffer.readline()\n"
)


def _item(work_id: str, *prerequisites: str) -> str:
    listed = ", ".join(prerequisites) or "none"
    return f"### [ ] {work_id} — Work\n\n- **Completion prerequisites:** {listed}\n"


_CLEAN = _item("AAA-001").encode()
CASES = (
    ("clean", {_QUEUE: _CLEAN}),
    ("cycle", {_QUEUE: _item("AAA-001", "AAA-001").encode()}),
    ("unknown-prerequisite", {_QUEUE: _item("AAA-001", "BBB-404").encode()}),
)


def _project(base: Path, files) -> Path:
    manifest = json.loads((REPOSITORY / "literate.project.json").read_bytes())
    root = base / "project"
    root.mkdir(parents=True)
    (root / "literate.project.json").write_text(json.dumps(manifest) + "\n")
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return root


_STATE: dict[str, object] = {}


def _toolchain():
    if "toolchain" not in _STATE:
        _STATE["toolchain"] = discover_python_toolchain(
            {}, pinned_command=(sys.executable,)
        )
    return _STATE["toolchain"]


def _skip_reason() -> str | None:
    """Why this host cannot run the mediated unit (an Unknown, never a pass)."""

    if "skip" not in _STATE:
        reason = None
        if python_builder._startup_archive_sealing() is None:
            reason = "this runtime cannot seal a memfd"
        elif select_supported_runtime(_toolchain()) is None:
            reason = "Unsupported: the runtime is not a reviewed supported runtime"
        else:
            support = mediation.mediation_support(
                stage_python=sys.executable, deadline=time.monotonic() + 60
            )
            if not support.supported:
                reason = f"Unsupported: mediation {support.reason}"
        _STATE["skip"] = reason
    return _STATE["skip"]


class MediatedContractTests(unittest.TestCase):
    """Reviewed data only; runs everywhere."""

    def test_every_held_input_has_a_reviewed_kind_and_identity(self) -> None:
        for runtime in SUPPORTED_RUNTIMES:
            shape = mediated_runtime_namespace(runtime)
            self.assertIsNotNone(shape)
            held = {
                item.path
                for item in runtime_loader_inputs(runtime)
                if item.binding == "held"
            }
            self.assertEqual({path for path, _kind in shape.held_kinds}, held)
            specs = runtime_namespace_specs(runtime)
            keys = [spec.path for spec in specs]
            self.assertEqual(keys, sorted(set(keys)))
            kinds = {spec.path: spec.kind for spec in specs}
            self.assertEqual(kinds[runtime.runtime_executable], "image")
            for path, _digest in runtime.shared_runtime_libraries:
                self.assertEqual(kinds[path], "image")
            for path in runtime.unbound_reads:
                self.assertEqual(kinds[path], "synthetic-absent")
            self.assertTrue(mediated_namespace_identity(runtime).startswith("sha256:"))
        self.assertEqual(len(MEDIATED_RUNTIME_NAMESPACES), len(SUPPORTED_RUNTIMES))

    def test_unlisted_or_unreviewed_shapes_are_unknown(self) -> None:
        other = dataclasses.replace(RUNTIME, name="unreviewed")
        with self.assertRaises(RuntimeInputsUnknown) as refused:
            runtime_namespace_specs(other)
        self.assertEqual(refused.exception.reason, "mediated_namespace_unlisted")
        shape = mediated_runtime_namespace(RUNTIME)
        missing = dataclasses.replace(shape, held_kinds=shape.held_kinds[1:])
        with (
            patch(
                "literate_ai.contracts.roadmap_unit.mediated_runtime_namespace",
                return_value=missing,
            ),
            self.assertRaises(RuntimeInputsUnknown) as refused,
        ):
            runtime_namespace_specs(RUNTIME)
        self.assertTrue(refused.exception.reason.startswith("mediated_held_kind"))
        unreviewed = dataclasses.replace(RUNTIME, unbound_reads=("/proc/self/status",))
        with (
            patch(
                "literate_ai.contracts.roadmap_unit.mediated_runtime_namespace",
                return_value=shape,
            ),
            self.assertRaises(RuntimeInputsUnknown) as refused,
        ):
            runtime_namespace_specs(unreviewed)
        self.assertEqual(
            refused.exception.reason, "mediated_unbound_read:/proc/self/status"
        )
        # The S4b runtime identity is untouched by the mediated shape.
        self.assertEqual(
            supported_runtime_identity(RUNTIME),
            supported_runtime_identity(dataclasses.replace(RUNTIME)),
        )

    def test_post_bind_assertion_requires_approved_digests_and_links(self) -> None:
        @dataclasses.dataclass
        class _Entry:
            path: str
            kind: str
            digest: str | None = None
            target: str | None = None

            @property
            def is_link(self) -> bool:
                return self.kind == "link"

        def namespace(**changes):
            entries = {
                RUNTIME.runtime_executable: _Entry(
                    RUNTIME.runtime_executable, "image", RUNTIME.runtime_digest
                )
            }
            for path, digest in RUNTIME.shared_runtime_libraries:
                entries[path] = _Entry(path, "image", digest)
            for item in runtime_loader_inputs(RUNTIME):
                if item.binding == "pin":
                    entries[item.path] = _Entry(item.path, "file", item.digest)
            entries.update(changes)
            return type("NS", (), {"entries": entries})()

        require_runtime_namespace(RUNTIME, namespace())
        bad = "sha256:" + "0" * 64
        for path in (
            RUNTIME.runtime_executable,
            RUNTIME.shared_runtime_libraries[0][0],
        ):
            with self.subTest(path=path), self.assertRaises(RuntimeInputsUnknown):
                require_runtime_namespace(
                    RUNTIME, namespace(**{path: _Entry(path, "image", bad)})
                )
        dangling = _Entry("/x/link", "link", target="/x/missing")
        with self.assertRaises(RuntimeInputsUnknown) as refused:
            require_runtime_namespace(RUNTIME, namespace(**{"/x/link": dangling}))
        self.assertEqual(refused.exception.reason, "mediated_link_unbound:/x/link")

    def test_mediation_requires_its_authority_and_one_deadline(self) -> None:
        toolchain = _toolchain()
        with self.assertRaises(ValueError):
            toolchain.observed_execution(
                INTERPRETER_FLAGS,
                {},
                "pass",
                b"x",
                cwd=None,
                deadline_seconds=5,
                result_prefix=b"R:",
                mediation=object(),
            )
        with self.assertRaises(ValueError):
            run_bound_roadmap_unit(REPOSITORY, mediation="yes")


@unittest.skipUnless(sys.platform == "linux", "the namespace owner is Linux-only")
class AncestorAnswerTests(unittest.TestCase):
    """A path below a bound non-directory is answered from bound facts only."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-s4d2b-anc-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "f.zip").write_bytes(b"zip")
        os.symlink("f.zip", self.root / "link")
        self.namespace = mediation.bind_namespace(
            [
                mediation.NamespaceSpec(str(self.root), "directory"),
                mediation.NamespaceSpec(str(self.root / "f.zip"), "file"),
                mediation.NamespaceSpec(str(self.root / "gone"), "absent"),
                mediation.NamespaceSpec(str(self.root / "link"), "link"),
            ],
            cwd=str(self.root),
            deadline=time.monotonic() + 30,
        )
        self.addCleanup(self.namespace.close)

        class _Process:
            pid = os.getpid()

        self.supervisor = mediation._Supervisor(
            namespace=self.namespace,
            process=_Process(),
            pidfd=-1,
            listener=-1,
            exec_memfd=-1,
            deadline=time.monotonic() + 30,
            discover=False,
            pipes={},
        )

    def answer(self, key: str):
        try:
            return ("entry", self.supervisor.lookup(key).path)
        except mediation._Emulated as emulated:
            return ("errno", -emulated.value)
        except mediation._Refusal as refusal:
            return ("refused", refusal.reason)

    def test_kernel_answers_below_bound_non_directories(self) -> None:
        import errno

        root = str(self.root)
        self.assertEqual(self.answer(root + "/f.zip"), ("entry", root + "/f.zip"))
        self.assertEqual(
            self.answer(root + "/f.zip/encodings/__init__.py"),
            ("errno", errno.ENOTDIR),
        )
        self.assertEqual(self.answer(root + "/gone/a/b"), ("errno", errno.ENOENT))
        # Below a link nothing is followed; below an unbound key nothing is
        # inferred; below a bound directory an unlisted key stays refused.
        self.assertEqual(self.answer(root + "/link/x"), ("refused", "unlisted-path"))
        self.assertEqual(self.answer(root + "/missing/x"), ("refused", "unlisted-path"))
        self.assertEqual(self.answer("/nowhere/at/all"), ("refused", "unlisted-path"))


class _MediatedHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reason = _skip_reason()
        if reason is not None:
            raise unittest.SkipTest(reason)
        cls.toolchain = _toolchain()
        cls.runtime = select_supported_runtime(cls.toolchain)


class MediatedObservationTests(_MediatedHost):
    """S1 mediated branch: the same child, its loader, images, archive, witness."""

    def bound(self):
        sources = {}
        for _name, member in STARTUP_ARCHIVE_MODULES:
            sources[member] = Path(self.runtime.stdlib_dir, member).read_bytes()
        archive = python_builder.sealed_startup_archive(sources)
        self.addCleanup(archive.close)
        owned = tempfile.mkdtemp(prefix="litai-s4d2b-")
        self.addCleanup(shutil.rmtree, owned, True)
        deadline = mediation.MediationDeadline(time.monotonic() + 300)
        namespace = mediation.bind_namespace(
            runtime_namespace_specs(self.runtime),
            cwd=policy.OWNED_CWD_KEY,
            owned_cwd=owned,
            startup_archive=archive,
            deadline=deadline,
        )
        authority = mediation.MediationAuthority(namespace)
        self.addCleanup(authority.close)
        require_runtime_namespace(self.runtime, namespace)
        return archive, authority, deadline

    def observe(self, code=_CHILD, payload=b"abc\n", *, toolchain=None, bound=None):
        archive, authority, deadline = bound or self.bound()
        return (toolchain or self.toolchain).observed_execution(
            INTERPRETER_FLAGS,
            dict(CONSTRUCTED_ENVIRONMENT),
            code,
            payload,
            cwd=None,
            deadline_seconds=120,
            result_prefix=b"R:",
            startup_archive=archive,
            direct_runtime=True,
            mediation=authority,
            mediation_deadline=deadline,
        )

    def test_same_child_subject_loader_images_archive_and_witness(self) -> None:
        bound = self.bound()
        archive, authority, _deadline = bound
        observed = self.observe(bound=bound)
        self.assertEqual(observed.result, b"4")
        subject = observed.subject
        section = subject.mediation
        self.assertIsNotNone(section)
        images = {key: digest for key, digest, _size in section.images}
        self.assertEqual(
            images[self.toolchain.runtime_executable], self.toolchain.runtime_digest
        )
        for path, digest in self.toolchain.shared_runtime_libraries:
            self.assertEqual(images[path], digest)
        self.assertIn(section.loader, images)
        self.assertLessEqual(set(images), set(section.history))
        self.assertEqual(section.data, ())
        self.assertEqual(subject.native_images, ())
        self.assertEqual(
            [member for _name, member in subject.startup_archive.modules],
            [member for _name, member in STARTUP_ARCHIVE_MODULES],
        )
        self.assertEqual(subject.startup_archive.digest, archive.digest)
        self.assertNotIn(
            policy.STARTUP_ARCHIVE_KEY, dict(subject.runtime_facts)["path"]
        )
        # The actual pinned unit's mediated subject closes exactly the S1
        # residuals of the policy table (S4d item 2) and is still incomplete.
        self.assertFalse(subject.complete)
        self.assertEqual(subject.bytecode_cache, "namespace-excluded")
        for name, _mechanism in policy.MEDIATED_SUBJECT_CLOSURES:
            self.assertNotIn(name, subject.residuals)
        witness = observed.mediation_witness
        self.assertTrue(authority.verify(witness, subject.observation_identity))
        self.assertFalse(authority.verify(witness, "sha256:" + "0" * 64))
        with self.assertRaises(TypeError):
            copy.deepcopy(observed)
        # A subject rebuilt from the same fields has the same identity but no
        # witness of its own; the original witness dies with its authority.
        rebuilt = dataclasses.replace(subject)
        self.assertEqual(rebuilt.observation_identity, subject.observation_identity)
        self.assertEqual(rebuilt.residuals, subject.residuals)
        authority.close()
        self.assertFalse(authority.verify(witness, subject.observation_identity))

    def test_kernel_inputs_closure_needs_the_complete_live_witness(self) -> None:
        """The reviewed mediated-only closure: only the live, complete witness
        of a clean child on an enforced-profile host closes the residual."""

        bound = self.bound()
        _archive, authority, _deadline = bound
        observed = self.observe(bound=bound)
        subject = observed.subject
        witness = observed.mediation_witness
        identity = subject.observation_identity
        self.assertEqual(
            authority.closed_residuals(witness, identity),
            (policy.KERNEL_INPUTS_RESIDUAL,),
        )
        self.assertTrue(witness.identities["enforced_profile"].startswith("sha256:"))
        # Missing witness, another projection, a bare MediatedRun, the subject.
        bare = mediation.MediatedRun(
            refusals=(),
            returncode=0,
            stdout=b"",
            stderr=b"",
            notifications=0,
            counts=(),
            journal=(),
            namespace_identity=None,
            policy_identity=mediation.mediation_policy_identity(),
            launch_identity=None,
            kernel_inputs=(),
            open_residuals=(),
        )
        for candidate, projection in (
            (None, identity),
            (witness, "sha256:" + "0" * 64),
            (bare, identity),
            (subject, identity),
        ):
            with self.subTest(candidate=type(candidate).__name__):
                self.assertEqual(authority.closed_residuals(candidate, projection), ())
        # An incomplete record (no enforced-profile evidence) closes nothing.
        incomplete = authority._issue(
            None,
            identity,
            {**witness.identities, "enforced_profile": None},
        )
        self.assertEqual(authority.closed_residuals(incomplete, identity), ())
        # A retired witness, then a closed authority, close nothing.
        self.assertTrue(authority.retire(incomplete))
        self.assertEqual(authority.closed_residuals(incomplete, identity), ())
        authority.close()
        self.assertEqual(authority.closed_residuals(witness, identity), ())

    def test_out_of_profile_host_and_failed_bindings_issue_no_witness(self) -> None:
        """An unsupported host feature or a failed hardware binding refuses the
        child, so there is no witness and nothing closes."""

        auxv = Path("/proc/self/auxv").read_bytes()
        pairs = dict(
            struct.unpack_from("<QQ", auxv, offset)
            for offset in range(0, len(auxv) - 15, 16)
        )
        present = pairs.get(26, 0) & -pairs.get(26, 0)  # lowest HWCAP2 bit here
        cases = [
            (
                "unsupported-hardware:",
                patch.object(
                    policy,
                    "UNSUPPORTED_HWCAP2",
                    (*policy.UNSUPPORTED_HWCAP2, (present, "HWCAP2_PRESENT")),
                ),
            ),
            (
                # The child's CPU set is not the one the check requires.
                "inherited-cpu-affinity",
                patch.object(mediation, "_cpu_list", return_value=None),
            ),
        ]
        if pairs.get(16, 0) & policy.HWCAP_PACA:
            cases.append(
                (
                    "exec-stop-pac-unbound",
                    patch.object(mediation, "_set_regset", lambda *_a: None),
                )
            )
        if not present:
            cases = cases[1:]
        for reason, change in cases:
            with self.subTest(reason=reason), change:
                with self.assertRaises(python_builder.BuildError) as refused:
                    self.observe()
                self.assertIn(reason, str(refused.exception))

    def test_fresh_namespaces_give_equal_semantic_subjects(self) -> None:
        first = self.observe()
        spare = [os.open(os.devnull, os.O_RDONLY) for _ in range(5)]
        try:
            second = self.observe()
        finally:
            for descriptor in spare:
                os.close(descriptor)
        self.assertEqual(
            first.subject.observation_identity, second.subject.observation_identity
        )
        second.subject.require_matches(first.subject)
        changed = self.observe(payload=b"abcd\n")
        # The payload is in the witness transcript, not the subject.
        self.assertEqual(
            changed.subject.observation_identity, first.subject.observation_identity
        )
        self.assertNotEqual(
            changed.mediation_witness.identities["transcript"],
            first.mediation_witness.identities["transcript"],
        )

    def test_unknown_controls(self) -> None:
        bad = "sha256:" + "0" * 64
        changed = {
            "runtime-digest": dataclasses.replace(self.toolchain, runtime_digest=bad),
            "libpython-digest": dataclasses.replace(
                self.toolchain,
                shared_runtime_libraries=tuple(
                    (path, bad) for path, _d in self.toolchain.shared_runtime_libraries
                ),
            ),
        }
        for name, toolchain in changed.items():
            with (
                self.subTest(control=name),
                self.assertRaises(python_builder.BuildError) as refused,
            ):
                self.observe(toolchain=toolchain)
            self.assertEqual(
                refused.exception.code, "builder.python_execution_subject_changed"
            )
        unknown = "builder.python_execution_subject_unknown"
        # A loader dlopen of an unlisted extension, and an unlisted open.
        for code in ("import _json\n" + _CHILD, "open('/etc/hostname')\n" + _CHILD):
            with (
                self.subTest(code=code[:20]),
                self.assertRaises(python_builder.BuildError) as refused,
            ):
                self.observe(code)
            self.assertEqual(refused.exception.code, unknown)
            self.assertIn("unlisted-path", str(refused.exception))
        # An archive that is not the one the namespace holds.
        archive, authority, deadline = self.bound()
        other = python_builder.sealed_startup_archive(
            {"encodings/__init__.py": b"# other\n"}
        )
        self.addCleanup(other.close)
        with self.assertRaises(python_builder.BuildError) as refused:
            self.observe(bound=(other, authority, deadline))
        self.assertIn("another archive", str(refused.exception))
        # /proc/<pid>/exe that is not the sealed loader: at the exec stop (the
        # first look), and later at the running-loader check.
        real_stat = os.stat
        for skipped, reason in ((0, "exec-stop-image"), (1, "proc-exe-not-loader")):
            seen = [0]

            def not_loader(path, *args, _skipped=skipped, _seen=seen, **kwargs):
                if isinstance(path, str) and path.endswith("/exe"):
                    _seen[0] += 1
                    if _seen[0] > _skipped:
                        return real_stat("/")
                return real_stat(path, *args, **kwargs)

            with self.subTest(reason=reason):
                with (
                    patch.object(mediation.os, "stat", not_loader),
                    self.assertRaises(python_builder.BuildError) as refused,
                ):
                    self.observe()
                self.assertIn(reason, str(refused.exception))
        # An extra inherited descriptor.
        old = "if libc.prctl(L(38)"
        with (
            patch.object(
                mediation,
                "_STAGE",
                mediation._STAGE.replace(old, "os.dup2(0, 9)\n" + old),
            ),
            self.assertRaises(python_builder.BuildError) as refused,
        ):
            self.observe()
        self.assertIn("inherited-descriptors", str(refused.exception))
        # A closed authority starts nothing.
        archive, authority, deadline = self.bound()
        authority.close()
        with (
            patch.object(
                mediation.subprocess, "Popen", side_effect=AssertionError("spawned")
            ),
            self.assertRaises(python_builder.BuildError),
        ):
            self.observe(bound=(archive, authority, deadline))

    def test_one_deadline_is_only_tightened(self) -> None:
        archive, authority, deadline = self.bound()
        before = deadline.value
        self.observe(bound=(archive, authority, deadline))
        self.assertLessEqual(deadline.value, before)
        deadline.tighten(time.monotonic() - 1)
        with (
            patch.object(
                mediation.subprocess, "Popen", side_effect=AssertionError("spawned")
            ),
            self.assertRaises(python_builder.BuildError),
        ):
            self.observe(bound=(archive, authority, deadline))


class MediatedFlipTests(unittest.TestCase):
    """Each bound input changes the identity, using private fixtures only."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-s4d2b-flip-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "lib").mkdir()
        (self.root / "lib" / "a.py").write_bytes(b"a = 1\n")
        (self.root / "ld.so.cache").write_bytes(b"cache")

    def identity(self, *, archive_source=b"# encodings\n") -> str:
        if python_builder._startup_archive_sealing() is None or sys.platform != "linux":
            self.skipTest("sealed memfds unavailable")
        archive = python_builder.sealed_startup_archive(
            {"encodings/__init__.py": archive_source}
        )
        owned = tempfile.mkdtemp(prefix="litai-s4d2b-owned-")
        try:
            with mediation.bind_namespace(
                [
                    mediation.NamespaceSpec(str(self.root / "lib"), "directory"),
                    mediation.NamespaceSpec(str(self.root / "lib" / "a.py"), "file"),
                    mediation.NamespaceSpec(str(self.root / "ld.so.cache"), "file"),
                    mediation.NamespaceSpec(str(self.root / "lib" / "a.pth"), "absent"),
                ],
                cwd=policy.OWNED_CWD_KEY,
                owned_cwd=owned,
                startup_archive=archive,
                deadline=time.monotonic() + 30,
            ) as namespace:
                return namespace.identity
        finally:
            archive.close()
            shutil.rmtree(owned, True)

    def test_flips(self) -> None:
        base = self.identity()
        self.assertEqual(self.identity(), base)
        self.assertNotEqual(self.identity(archive_source=b"# encodingz\n"), base)
        (self.root / "ld.so.cache").write_bytes(b"cachf")
        self.assertNotEqual(self.identity(), base)
        (self.root / "ld.so.cache").write_bytes(b"cache")
        (self.root / "lib" / "a.py").write_bytes(b"a = 2\n")
        self.assertNotEqual(self.identity(), base)
        (self.root / "lib" / "a.py").write_bytes(b"a = 1\n")
        (self.root / "lib" / "a.pth").write_bytes(b"")
        with self.assertRaises(mediation.MediationUnknown):
            self.identity()
        os.unlink(self.root / "lib" / "a.pth")
        (self.root / "lib" / "b.so").write_bytes(b"")
        self.assertNotEqual(self.identity(), base)  # a listing change


class MediatedBoundUnitTests(_MediatedHost):
    """The ACTUAL bound unit under mediation on the reviewed runtime."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.first = run_bound_roadmap_unit(
            REPOSITORY, toolchain=cls.toolchain, mediation=True
        )
        spacers = [os.open(os.devnull, os.O_RDONLY) for _ in range(3)]
        try:
            cls.second = run_bound_roadmap_unit(
                REPOSITORY, toolchain=cls.toolchain, mediation=True
            )
        finally:
            for descriptor in spacers:
                os.close(descriptor)
        cls.oracle = run_bound_roadmap_unit(REPOSITORY, toolchain=cls.toolchain)

    def test_result_is_unknown_with_every_residual_open(self) -> None:
        for observation in (self.first, self.second):
            self.assertTrue(observation.unknown)
            self.assertEqual(
                observation.reason, "residuals_open", observation.to_dict()
            )
            self.assertEqual(observation.publication, "disabled")
            # The reviewed mediated-only closures, through the live witness:
            # the S1 residuals and kernel-provided-inputs. Still Unknown: the
            # gate also holds publication and the S4c pending residuals.
            closed = {name for name, _m in policy.MEDIATED_SUBJECT_CLOSURES}
            closed.add(policy.KERNEL_INPUTS_RESIDUAL)
            self.assertEqual(set(observation.open_residuals) & closed, set())
            self.assertEqual(observation.open_residuals, ())
            # The producer attestation the consumer checks (D70).
            attestation = json.loads(observation.documents["S"])[
                "kernel_inputs_closure"
            ]
            mediation_section = json.loads(observation.documents["S"])["mediation"]
            self.assertEqual(attestation["schema"], policy.KERNEL_INPUTS_CLOSURE_SCHEMA)
            self.assertEqual(attestation["closed"], [policy.KERNEL_INPUTS_RESIDUAL])
            self.assertEqual(attestation["policy"], mediation_section["policy"])
            self.assertEqual(
                attestation["kernel_inputs"], mediation_section["kernel_inputs"]
            )
            self.assertEqual(attestation["projection"], mediation_section["projection"])
            self.assertTrue(attestation["enforced_profile"].startswith("sha256:"))
            # The unmediated oracle keeps every required residual.
            self.assertLessEqual(
                set(REQUIRED_OPEN_RESIDUALS), set(self.oracle.open_residuals)
            )
            self.assertNotIn(policy.KERNEL_INPUTS_RESIDUAL, self.oracle.open_residuals)
        self.assertNotIn(
            "kernel_inputs_closure", json.loads(self.oracle.documents["S"])
        )

    def test_parity_with_the_unmediated_oracle_and_canonical(self) -> None:
        canonical = canonical_roadmap_outcome(
            lambda: require_project_roadmap_acyclic(REPOSITORY)
        )
        self.assertEqual(self.oracle.observed, canonical)
        self.assertEqual(self.first.observed, canonical)
        self.assertEqual(self.first.served_stdlib, self.oracle.served_stdlib)
        self.assertEqual(self.first.child_runs, self.oracle.child_runs)

    def test_fresh_mediated_runs_are_identical_and_distinct_from_unmediated(
        self,
    ) -> None:
        self.assertIsNotNone(self.first.pin_identity)
        self.assertEqual(self.first.pin_identity, self.second.pin_identity)
        self.assertEqual(self.first.documents, self.second.documents)
        self.assertNotEqual(self.first.pin_identity, self.oracle.pin_identity)
        subject = json.loads(self.first.documents["S"])
        section = subject["mediation"]
        self.assertEqual(
            set(section),
            {
                "policy",
                "namespace",
                "launch",
                "kernel_inputs",
                "runtime_namespace",
                "projection",
            },
        )
        self.assertEqual(
            section["runtime_namespace"], mediated_namespace_identity(self.runtime)
        )
        self.assertNotIn("mediation", json.loads(self.oracle.documents["S"]))
        for name in ("J", "S", "M"):
            text = self.first.documents[name].decode()
            self.assertNotIn("/proc/self/fd/", text)
            self.assertNotIn("litai-bound-unit-", text)
        kinds = {name: kind for name, kind, _o in subject["modules"]}
        self.assertEqual(kinds["encodings.utf_8"], "startup-archive")
        self.assertEqual(kinds["json"], "served-stdlib")

    def test_project_parity_across_roadmaps(self) -> None:
        base = Path(tempfile.mkdtemp(prefix="litai-s4d2b-cases-"))
        self.addCleanup(shutil.rmtree, base, True)
        for name, files in CASES:
            with self.subTest(case=name):
                root = _project(base / name, files)
                canonical = canonical_roadmap_outcome(
                    lambda root=root: require_project_roadmap_acyclic(root)
                )
                mediated = run_bound_roadmap_unit(
                    root, toolchain=self.toolchain, mediation=True
                )
                oracle = run_bound_roadmap_unit(root, toolchain=self.toolchain)
                self.assertEqual(mediated.reason, "residuals_open", mediated.to_dict())
                self.assertEqual(mediated.observed, canonical)
                self.assertEqual(oracle.observed, canonical)
                self.assertEqual(bool(mediated.documents), canonical.status == "pass")

    def test_unlisted_runtime_is_unknown_without_a_child(self) -> None:
        other = dataclasses.replace(self.toolchain, runtime_digest="sha256:" + "0" * 64)
        with patch.object(
            mediation.subprocess, "Popen", side_effect=AssertionError("spawned")
        ):
            observation = run_bound_roadmap_unit(
                REPOSITORY, toolchain=other, mediation=True
            )
        self.assertEqual(observation.reason, "mediation:runtime_unlisted")
        self.assertIsNone(observation.pin_identity)

    def test_a_witness_that_is_not_live_is_unknown(self) -> None:
        with patch.object(mediation.MediationAuthority, "verify", return_value=False):
            observation = run_bound_roadmap_unit(
                REPOSITORY, toolchain=self.toolchain, mediation=True
            )
        self.assertEqual(observation.reason, "mediation_witness_not_live")
        self.assertEqual(observation.documents, {})


def _in_child(work):
    """Fork WITHOUT exec; the child reports ``work()`` as JSON and exits at once."""

    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - child
        os.close(read)
        try:
            result = work()
        except BaseException as exc:  # noqa: BLE001 - reported to the parent
            result = {"raised": type(exc).__name__}
        os.write(write, json.dumps(result).encode())
        os._exit(0)
    os.close(write)
    with os.fdopen(read, "rb") as stream:
        result = json.loads(stream.read() or b"null")
    os.waitpid(pid, 0)
    return result


def _in_thread(work):
    """Run ``work`` in a foreign thread of this process; return what it did."""

    seen = {}

    def body():
        try:
            seen["result"] = work()
        except BaseException as exc:  # noqa: BLE001 - reported to the caller
            seen["raised"] = exc

    thread = threading.Thread(target=body)
    thread.start()
    thread.join()
    return seen


class MediatedBoundLifetimeTests(_MediatedHost):
    """Bridge custody over a MEDIATED bound state (the S4d-2b/S4a-S4c merge).

    The bridge's ``_BoundState.close`` is the one release path of every unwind;
    a mediated state must retire its ``MediationAuthority`` there, under the
    authority's own owner guard, before the archive and the owned directory.
    A foreign thread, a forked child and a retired outer pass release nothing
    that is still the owner's.
    """

    def live(self, state) -> dict[str, object]:
        return {
            "authority_closed": state.authority.closed,
            "archive_open": state.archive is not None and not state.archive.closed,
            "owned": state.owned is not None and state.owned.is_dir(),
        }

    def held_mediated_state(self):
        """A real mediated run whose unwinding close is deferred to the test."""

        real_close = runner._BoundState.close
        held = []

        def close(state):
            if state.authority is not None and not held:
                held.append(state)
                return None
            return real_close(state)

        with patch.object(runner._BoundState, "close", close):
            observation = run_bound_roadmap_unit(
                REPOSITORY, toolchain=self.toolchain, mediation=True
            )
        self.assertEqual(observation.reason, "residuals_open", observation.to_dict())
        self.assertEqual(len(held), 1)
        state = held[0]
        self.addCleanup(real_close, state)
        self.assertEqual(
            self.live(state),
            {"authority_closed": False, "archive_open": True, "owned": True},
        )
        return state, real_close

    def test_foreign_thread_fork_and_outer_pass_close_release_nothing(self) -> None:
        state, real_close = self.held_mediated_state()
        owned = state.owned
        intact = {"authority_closed": False, "archive_open": True, "owned": True}
        # A foreign thread: the authority's owner guard refuses, nothing moves.
        self.assertEqual(_in_thread(lambda: real_close(state)), {"result": None})
        self.assertEqual(self.live(state), intact)
        self.assertEqual(_in_thread(state.authority.close), {"result": False})
        # A child forked without exec: the PID and fork-token guards refuse.
        child = _in_child(
            lambda: (
                real_close(state),
                {"authority_close": state.authority.close(), **self.live(state)},
            )[1]
        )
        self.assertEqual(child, {"authority_close": False, **intact})
        self.assertEqual(self.live(state), intact)
        # The bridge's outer pass adopts the mediated state's close.
        with outer_observation_pass() as handoff:
            handoff._on_retire(lambda: real_close(state))
            seen = _in_thread(handoff.retire)
            self.assertIsInstance(seen.get("raised"), OuterPassRefused)
            self.assertEqual(str(seen["raised"]), "outer_pass_foreign_thread")
            self.assertEqual(self.live(state), intact)
        self.assertEqual(handoff.state, "closed")
        self.assertEqual(
            _in_child(lambda: (handoff.retire(), self.live(state))[1]),
            {"raised": "OuterPassRefused"},
        )
        self.assertEqual(self.live(state), intact)
        # The pass has closed: the final checks, mediated ones included, hold.
        runner._bound_final_checks(state, outer=handoff)
        # The owner retires: the authority first, then the archive and directory.
        order = []
        archive_type = type(state.archive)
        real_archive_close = archive_type.close

        def archive_close(archive):
            order.append(("archive", state.authority.closed))
            return real_archive_close(archive)

        with patch.object(archive_type, "close", archive_close):
            handoff.retire()
        self.assertEqual(order, [("archive", True)])
        self.assertTrue(state.authority.closed)
        self.assertIsNone(state.archive)
        self.assertIsNone(state.owned)
        self.assertFalse(owned.exists())
        with self.assertRaises(runner._BoundUnknown) as raised:
            runner._bound_mediation_final_checks(state)
        self.assertEqual(raised.exception.reason, "mediation_witness_not_live")
        handoff.retire()  # idempotent: nothing left to release

    def test_foreign_close_after_the_owner_closed_the_authority(self) -> None:
        # Codex counterexample (codex-combined-closed-authority-foreign-cleanup-
        # af15.json): once the owner had closed the authority, a foreign
        # thread's close saw ``authority.closed`` and released the owner's
        # archive and owned directory.
        state, real_close = self.held_mediated_state()
        owned, archive = state.owned, state.archive
        self.assertTrue(state.authority.close())
        self.assertTrue(state.authority.closed)
        self.assertEqual(_in_thread(lambda: real_close(state)), {"result": None})
        self.assertIs(state.owned, owned)
        self.assertIs(state.archive, archive)
        self.assertTrue(owned.is_dir())
        self.assertFalse(archive.closed)
        # A child forked without exec releases nothing either.
        self.assertEqual(
            _in_child(lambda: (real_close(state), state.owned is not None)[1]),
            True,
        )
        self.assertTrue(owned.is_dir())
        self.assertFalse(archive.closed)

    def test_owner_close_after_a_closed_authority_releases_exactly_once(self) -> None:
        state, real_close = self.held_mediated_state()
        owned, archive = state.owned, state.archive
        self.assertTrue(state.authority.close())
        calls = []
        archive_type = type(archive)
        real_archive_close = archive_type.close

        def archive_close(item):
            calls.append(item)
            return real_archive_close(item)

        with patch.object(archive_type, "close", archive_close):
            real_close(state)
            real_close(state)  # idempotent: nothing left to release
        self.assertEqual(calls, [archive])
        self.assertTrue(archive.closed)
        self.assertIsNone(state.archive)
        self.assertIsNone(state.owned)
        self.assertFalse(owned.exists())
        self.assertTrue(state.authority.closed)

    def test_every_unwind_path_retires_the_authority_before_the_archive(self) -> None:
        def unknown(_state):
            raise runner._BoundUnknown("forced_unknown")

        def failure(_state):
            raise RuntimeError("forced failure")

        cases = (
            ("residuals_open", None),
            ("forced_unknown", patch.object(runner, "_bound_document_set", unknown)),
            (
                "failed:RuntimeError",
                patch.object(runner, "_bound_final_checks", failure),
            ),
        )
        real_close = runner._BoundState.close
        for reason, forced in cases:
            with self.subTest(reason=reason):
                seen = []

                def close(state, seen=seen):
                    seen.append(state)
                    archive = state.archive
                    record = {
                        "owned": state.owned,
                        "authority": state.authority,
                        "archive": archive,
                    }
                    real_close(state)
                    record["after"] = {
                        "authority_closed": state.authority.closed,
                        "archive_closed": archive.closed,
                        "owned": record["owned"].exists(),
                    }
                    seen[-1] = record

                with patch.object(runner._BoundState, "close", close):
                    if forced is None:
                        observation = run_bound_roadmap_unit(
                            REPOSITORY, toolchain=self.toolchain, mediation=True
                        )
                    else:
                        with forced:
                            observation = run_bound_roadmap_unit(
                                REPOSITORY, toolchain=self.toolchain, mediation=True
                            )
                self.assertEqual(observation.reason, reason, observation.to_dict())
                self.assertEqual(len(seen), 1)
                self.assertEqual(
                    seen[0]["after"],
                    {"authority_closed": True, "archive_closed": True, "owned": False},
                )


if __name__ == "__main__":
    unittest.main()

"""S4d-3a: the zero-child mediated input projection and the producer's agreement.

The projection is a pure function of bound facts and the projecting process's
own kernel facts; it starts no process. The mediated bound unit computes it
once before its first child, and every child must agree with it at ready, at
result and at exit. Nothing here closes a residual: every result stays Unknown.
Executing classes need the reviewed Homebrew 3.15.2 runtime and every mediation
kernel feature; elsewhere they skip (Unsupported), never pass.
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import native_mediation as mediation
from literate_ai.adapters.builders import discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder
from literate_ai.adapters.roadmap_runtime import select_supported_runtime
from literate_ai.adapters.roadmap_unit import run_bound_roadmap_unit
from literate_ai.contracts import native_mediation as policy
from literate_ai.contracts import roadmap_unit as contract

REPOSITORY = Path(__file__).resolve().parents[2]
LINUX = sys.platform == "linux"
_STATE: dict[str, object] = {}


def _toolchain():
    if "toolchain" not in _STATE:
        _STATE["toolchain"] = discover_python_toolchain(
            {}, pinned_command=(sys.executable,)
        )
    return _STATE["toolchain"]


def _skip_reason() -> str | None:
    if "skip" not in _STATE:
        reason = None
        if not LINUX or python_builder._startup_archive_sealing() is None:
            reason = "Unsupported: sealed memfds unavailable"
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


class ProjectionContractTests(unittest.TestCase):
    def test_reviewed_tables_are_in_the_policy_and_profile_documents(self) -> None:
        document = policy.native_mediation_policy_document()
        self.assertEqual(
            document["auxv"]["from_loader_image"],
            [[4, "AT_PHENT"], [5, "AT_PHNUM"], [8, "AT_FLAGS"]],
        )
        self.assertEqual(
            document["projection_schema"], policy.MEDIATED_PROJECTION_SCHEMA
        )
        bound = {name for _n, name in policy.AUXV_BOUND}
        for _number, name in policy.AUXV_FROM_LOADER_IMAGE:
            self.assertIn(name, bound)
        self.assertEqual(len(contract.MEDIATED_CONSUMER_PROFILES), 1)
        profile = contract.MEDIATED_CONSUMER_PROFILES[0]
        self.assertIs(contract.mediated_consumer_profile(profile.name), profile)
        self.assertIsNone(contract.mediated_consumer_profile("unreviewed"))
        runtime = contract.SUPPORTED_RUNTIMES[0]
        self.assertIs(contract.mediated_consumer_profile_for_runtime(runtime), profile)
        first = contract.mediated_consumer_profile_document(profile, runtime)
        self.assertEqual(first["projection_schema"], policy.MEDIATED_PROJECTION_SCHEMA)
        self.assertEqual(
            first, contract.mediated_consumer_profile_document(profile, runtime)
        )

    def test_projection_identity_covers_every_field(self) -> None:
        base = mediation.MediatedInputProjection("p", "n", "l", "k", "r")
        for field in (
            "policy",
            "namespace",
            "launch",
            "kernel_inputs",
            "runtime_namespace",
        ):
            with self.subTest(field=field):
                changed = mediation.MediatedInputProjection(
                    **{
                        name: ("x" if name == field else getattr(base, name))
                        for name in (
                            "policy",
                            "namespace",
                            "launch",
                            "kernel_inputs",
                            "runtime_namespace",
                        )
                    }
                )
                self.assertNotEqual(changed.identity, base.identity)
        self.assertEqual(
            base.identity,
            mediation.MediatedInputProjection("p", "n", "l", "k", "r").identity,
        )


@unittest.skipUnless(LINUX, "the namespace owner is Linux-only")
class ZeroChildProjectionTests(unittest.TestCase):
    """The projection over a private fixture: no process, exact launch identity."""

    loader = "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"

    def setUp(self) -> None:
        if not os.path.isfile(self.loader):
            self.skipTest("Unsupported: no aarch64 loader at the reviewed path")
        self.root = Path(tempfile.mkdtemp(prefix="litai-s4d3a-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        # A private copy of the runtime image whose PT_INTERP names the loader.
        runtime = os.path.realpath(sys.executable)
        with open(runtime, "rb") as stream:
            interpreter = mediation.elf_interpreter_of_descriptor(stream.fileno())
        if interpreter is None:
            self.skipTest("Unsupported: runtime has no PT_INTERP")
        self.image = str(self.root / "python")
        shutil.copyfile(runtime, self.image)
        specs = [mediation.NamespaceSpec(self.image, "image")]
        key = interpreter
        for _depth in range(policy.MAX_LINK_DEPTH):
            if not os.path.islink(key):
                specs.append(mediation.NamespaceSpec(key, "image"))
                break
            specs.append(mediation.NamespaceSpec(key, "link"))
            target = os.readlink(key)
            if not target.startswith("/"):
                target = key.rsplit("/", 1)[0] + "/" + target
            key = os.path.normpath(target)
        self.loader_key = key
        owned = tempfile.mkdtemp(prefix="litai-s4d3a-owned-", dir=self.root)
        os.chmod(owned, 0o700)
        self.namespace = mediation.bind_namespace(
            specs,
            cwd=policy.OWNED_CWD_KEY,
            owned_cwd=owned,
            deadline=time.monotonic() + 60,
        )
        self.addCleanup(self.namespace.close)

    def test_kernel_projection_uses_the_loader_image_and_the_stage_limits(self) -> None:
        with (
            patch.object(
                mediation.subprocess, "Popen", side_effect=AssertionError("spawn")
            ),
            patch.object(os, "fork", side_effect=AssertionError("fork")),
        ):
            facts = mediation.kernel_projection(self.namespace, self.image)
        entry = self.namespace.entries[self.loader_key]
        header = os.pread(entry.memfd, 64, 0)
        phent, phnum = struct.unpack_from("<HH", header, 0x36)
        auxv = dict((name, value) for name, value in facts["auxv"])
        self.assertEqual(
            (auxv["AT_PHENT"], auxv["AT_PHNUM"], auxv["AT_FLAGS"]), (phent, phnum, 0)
        )
        self.assertNotIn("AT_RANDOM", auxv)
        limits = {row[0]: (row[1], row[2]) for row in facts["limits"]}
        for _number, _name, label, soft, hard in policy.RESOURCE_LIMITS:
            self.assertEqual(limits[label], (str(soft), str(hard)))
        self.assertEqual(facts["uname"][0], os.uname().sysname)
        self.assertTrue(mediation.kernel_inputs_identity(facts).startswith("sha256:"))

    def test_launch_identity_is_the_one_launch_computes(self) -> None:
        arguments = ["-S", "-c", "pass"]
        environment = {"LC_ALL": "C"}
        projected = mediation.exchange_launch_identity(
            self.namespace,
            executable=self.image,
            arguments=arguments,
            environment=environment,
        )
        # The real launch path, stopped before any process exists.
        with (
            patch.object(
                mediation,
                "mediation_support",
                return_value=mediation.MediationSupport(True, "injected"),
            ),
            patch(
                "literate_ai.adapters._processes.create_process_tree_ownership",
                side_effect=OSError(24, "stop before any process"),
            ),
            patch.object(
                mediation.subprocess, "Popen", side_effect=AssertionError("spawned")
            ),
        ):
            run = mediation.MediatedChild.launch(
                self.namespace,
                executable=self.image,
                arguments=arguments,
                environment=environment,
                deadline=time.monotonic() + 60,
                stage_python=sys.executable,
                stdin=None,
                exchange=True,
            )
        self.assertIsInstance(run, mediation.MediatedRun)
        self.assertEqual(run.launch_identity, projected)
        other = mediation.exchange_launch_identity(
            self.namespace,
            executable=self.image,
            arguments=["-S", "-c", "pass "],
            environment=environment,
        )
        self.assertNotEqual(other, projected)

    def test_projection_refusals_and_closed_namespace(self) -> None:
        with self.assertRaises(mediation.MediationUnknown) as refused:
            mediation.exchange_launch_identity(
                self.namespace, executable="/nowhere", arguments=[], environment={}
            )
        self.assertEqual(refused.exception.reason, "executable-not-image")
        with self.assertRaises(ValueError):
            mediation.mediated_input_projection(
                self.namespace,
                executable=self.image,
                arguments=[],
                environment={},
                runtime_namespace="",
            )
        projection = mediation.mediated_input_projection(
            self.namespace,
            executable=self.image,
            arguments=[],
            environment={},
            runtime_namespace="sha256:" + "0" * 64,
        )
        self.assertEqual(projection.namespace, self.namespace.identity)
        self.namespace.close()
        with self.assertRaises(mediation.MediationUnknown):
            mediation.kernel_projection(self.namespace, self.image)


_ZERO_CHILD_PROBE = textwrap.dedent(
    """
    import json, os, subprocess, sys, tempfile, time
    def refuse(*a, **k):
        raise AssertionError("spawn attempted")
    subprocess.Popen = refuse
    os.fork = refuse
    os.posix_spawn = refuse
    os.execv = os.execve = refuse
    from literate_ai.adapters import native_mediation as m
    from literate_ai.adapters.builders.python import (
        _EXECUTION_SUBJECT_REPORT, mediated_launch_inputs, sealed_startup_archive)
    from literate_ai.adapters.roadmap_runtime import (
        mediated_namespace_identity, require_runtime_namespace, runtime_namespace_specs)
    from literate_ai.adapters.roadmap_unit import ROADMAP_BOUND_UNIT_BOOTSTRAP
    from literate_ai.contracts import native_mediation as policy
    from literate_ai.contracts.roadmap_unit import (
        CONSTRUCTED_ENVIRONMENT, INTERPRETER_FLAGS, STARTUP_ARCHIVE_MODULES,
        SUPPORTED_RUNTIMES)
    runtime = SUPPORTED_RUNTIMES[0]
    sources = {member: open(os.path.join(runtime.stdlib_dir, member), "rb").read()
               for _n, member in STARTUP_ARCHIVE_MODULES}
    archive = sealed_startup_archive(sources)
    owned = tempfile.mkdtemp(prefix="litai-s4d3a-probe-")
    os.chmod(owned, 0o700)
    ns = m.bind_namespace(runtime_namespace_specs(runtime), cwd=policy.OWNED_CWD_KEY,
                          owned_cwd=owned, startup_archive=archive,
                          deadline=time.monotonic() + 120)
    require_runtime_namespace(runtime, ns)
    arguments, environment = mediated_launch_inputs(
        INTERPRETER_FLAGS, dict(CONSTRUCTED_ENVIRONMENT),
        _EXECUTION_SUBJECT_REPORT + ROADMAP_BOUND_UNIT_BOOTSTRAP)
    p = m.mediated_input_projection(ns, executable=runtime.runtime_executable,
        arguments=arguments, environment=environment,
        runtime_namespace=mediated_namespace_identity(runtime))
    ns.close(); archive.close(); os.rmdir(owned)
    print(json.dumps({"identity": p.identity, "policy": p.policy,
        "namespace": p.namespace, "launch": p.launch,
        "kernel_inputs": p.kernel_inputs, "runtime_namespace": p.runtime_namespace}))
    """
)


class ProducerAgreementTests(unittest.TestCase):
    """The real mediated bound unit agrees with an independent zero-child projection."""

    @classmethod
    def setUpClass(cls) -> None:
        reason = _skip_reason()
        if reason is not None:
            raise unittest.SkipTest(reason)
        cls.toolchain = _toolchain()
        cls.first = run_bound_roadmap_unit(
            REPOSITORY, toolchain=cls.toolchain, mediation=True
        )
        cls.second = run_bound_roadmap_unit(
            REPOSITORY, toolchain=cls.toolchain, mediation=True
        )

    def subject(self, observation) -> dict:
        self.assertEqual(observation.reason, "residuals_open", observation.to_dict())
        return json.loads(observation.documents["S"])

    def test_every_child_agreed_and_the_projection_is_recorded_and_pinned(self) -> None:
        first, second = self.subject(self.first), self.subject(self.second)
        section = first["mediation"]
        self.assertTrue(section["projection"].startswith("sha256:"))
        self.assertEqual(section, second["mediation"])
        self.assertEqual(self.first.pin_identity, self.second.pin_identity)
        # Closed only through the final child's live, complete witness.
        self.assertNotIn("kernel-provided-inputs", self.first.open_residuals)
        self.assertTrue(self.first.unknown)

    def test_an_independent_zero_child_process_derives_the_same_projection(
        self,
    ) -> None:
        completed = subprocess.run(
            [sys.executable, "-c", _ZERO_CHILD_PROBE],
            capture_output=True,
            text=True,
            timeout=300,
            env={**os.environ, "PYTHONPATH": str(REPOSITORY / "src")},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        derived = json.loads(completed.stdout.strip().splitlines()[-1])
        section = self.subject(self.first)["mediation"]
        self.assertEqual(derived["identity"], section["projection"])
        for name in (
            "policy",
            "namespace",
            "launch",
            "kernel_inputs",
            "runtime_namespace",
        ):
            self.assertEqual(derived[name], section[name], name)

    def test_disagreement_is_unknown(self) -> None:
        real = mediation.kernel_projection

        def other_hwcap(namespace, executable):
            facts = real(namespace, executable)
            facts["auxv"] = [
                [name, (value ^ 1) if name == "AT_HWCAP" else value]
                for name, value in facts["auxv"]
            ]
            return facts

        with patch.object(mediation, "kernel_projection", other_hwcap):
            observation = run_bound_roadmap_unit(
                REPOSITORY, toolchain=self.toolchain, mediation=True
            )
        self.assertEqual(
            observation.reason,
            "child_observation:builder.python_execution_subject_unknown",
            observation.to_dict(),
        )
        self.assertIsNone(observation.pin_identity)
        with patch.object(
            mediation, "exchange_launch_identity", return_value="sha256:" + "1" * 64
        ):
            observation = run_bound_roadmap_unit(
                REPOSITORY, toolchain=self.toolchain, mediation=True
            )
        self.assertEqual(
            observation.reason,
            "child_observation:builder.python_execution_subject_unknown",
        )

    def test_profile_target_mismatch_starts_no_child(self) -> None:
        import literate_ai.adapters.roadmap_unit as runner

        with (
            patch.object(
                runner,
                "roadmap_mediated_profile_target_identity",
                return_value=runner._identity({"other": True}),
            ),
            patch.object(
                mediation.subprocess, "Popen", side_effect=AssertionError("spawned")
            ),
        ):
            observation = run_bound_roadmap_unit(
                REPOSITORY, toolchain=self.toolchain, mediation=True
            )
        self.assertEqual(observation.reason, "mediation:target_profile_mismatch")
        self.assertEqual(observation.child_runs, 0)


if __name__ == "__main__":
    unittest.main()

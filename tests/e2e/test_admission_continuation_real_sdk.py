"""S5: admitted-source continuation over a real repository-sourced native SDK.

The starter Component declares one repository source, `portable-lib`, at the
commit of a real local git repository holding the committed
`tests/fixtures/native_sdk` CMake/C vendor. The project's Python Flavor
contributes the SDK build recipe. Public `litai lock` resolves the source into a
RepositorySourceLock. Public `litai generate --admit --rebuild-after-admit
--allow-host-execution` then:

1. acquires the SDK once, through the real NativeSdkProjectAcquisition (real git
   transport, CMake configure and build with the host C compiler, CAS custody),
   under a validated borrow of the command's one lifecycle lock;
2. generates with only the model provider faked (`tests/support/fake_claude.py`
   writes a program that calls the SDK's native `scale` on every run);
3. admits and publishes the generated source; and
4. continues with an accepted-source Standard rebuild that reuses exactly the
   original live SDK inputs under its own validated borrow (no second build),
   then builds, runs generated tests, executes, packages and independently
   accepts the product with the real SDK runtime.

The only transport seam is the existing fixture mapping of the declared
`https://example.test/...` repository URL to the local vendor repository's
`file://` URI for git (repository URLs must be https or ssh). The admission
verifier command is an operator-supplied syntax check, because the SDK exists
only inside the lifecycle's scoped SDK custody; actual SDK use is proved by the
continuation's generated tests, execution and independent acceptance.

Reading locked authority re-resolves the repository source lock, which fetches
the locked commit into a temporary checkout without building; that existing
lock-currency check precedes every SDK decision in `generate`, `plan` and
`rebuild`. The refusal controls therefore require that no SDK acquisition fetch,
native command or publication happens, and record the verification fetches
separately.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import shutil
import sys
import threading
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import patch

import literate_ai.adapters.lifecycle_lock as lifecycle_lock_module
import literate_ai.adapters.native_sdk_build as native_sdk_build
import literate_ai.cli.rebuild as rebuild_cli
from literate_ai.adapters.builders._process import run_bounded_process
from literate_ai.adapters.lifecycle_lock import current_lifecycle_owner
from literate_ai.adapters.native_sdk_acquisition import NativeSdkProjectAcquisition
from literate_ai.adapters.native_sdk_generation import native_sdk_generation_identities
from literate_ai.adapters.standard_lifecycle_binding import (
    resolve_standard_project_lifecycle_driver,
)
from literate_ai.contracts import (
    RepositoryRevisionKind,
    RepositoryRevisionSelector,
)
from literate_ai.contracts.authoring_markdown import (
    parse_authoring_markdown,
    render_authoring_markdown,
)
from literate_ai.contracts.identity import ContentIdentity, HashAlgorithm
from literate_ai.contracts.native_sdks import NativeSdkBuildRecipe
from tests.e2e.test_admission_continuation_identity import (
    SAMPLE,
    _PublicAdmissionContinuation,
    observe_owners,
)
from tests.support import fixtures_test_native_sdk_build as native_sdk_fixture
from tests.support.fixtures_test_repository_sources import dependency

# Operator-supplied admission verifier: the generated program imports the SDK,
# which exists only inside the lifecycle's scoped SDK custody.
SOURCE_CHECK = json.dumps(
    [sys.executable, "-c", "import ast;ast.parse(open('source/main.py').read())"]
)
# A changed recipe changes its Flavor revision, which the lock no longer names.
RECIPE_DRIFT_CODE = "locked_generation.flavor_stale"
CONTRACT = b"The vendor.math public scale(value, factor) returns their product.\n"


@dataclass
class SdkObservation:
    """What the real SDK owners did during one public command."""

    # Git commands naming the repository, split by owner: the locked-authority
    # reader re-resolves the source lock (a fetch into a temporary checkout, no
    # build) before any SDK acquisition; the acquisition fetches to build.
    verification_transport: list[tuple[str, ...]] = field(default_factory=list)
    transport: list[tuple[str, ...]] = field(default_factory=list)
    acquiring: bool = False
    native: list[tuple[str, ...]] = field(default_factory=list)
    acquired: list[object] = field(default_factory=list)
    borrows: list[tuple[str, object]] = field(default_factory=list)
    reused: list[object] = field(default_factory=list)


def _host_compiler() -> str | None:
    return shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")


@unittest.skipUnless(
    shutil.which("cmake") and _host_compiler() and shutil.which("git"),
    "the real repository-sourced SDK needs git, CMake and a host C compiler",
)
class _RealSdkContinuation(_PublicAdmissionContinuation):
    def setUp(self) -> None:
        super().setUp()
        vendor = native_sdk_fixture.NativeSdkBuildTests(
            "test_real_repository_pipeline_retains_native_sdk_for_relocation"
        )
        self.addCleanup(vendor.doCleanups)
        vendor.setUp()
        self.vendor = vendor
        self.component = self.project / SAMPLE
        self.sdk = SdkObservation()
        self._author_repository_source()

        def local_transport(command, **kwargs):
            command = tuple(command)
            if dependency().repository_url in command:
                (
                    self.sdk.transport
                    if self.sdk.acquiring
                    else self.sdk.verification_transport
                ).append(command)
            return run_bounded_process(
                tuple(
                    vendor.source.as_uri()
                    if item == dependency().repository_url
                    else item
                    for item in command
                ),
                **kwargs,
            )

        transport = patch(
            "literate_ai.adapters.source.repository_git.run_bounded_process",
            side_effect=local_transport,
        )
        transport.start()
        self.addCleanup(transport.stop)
        (self.component / "component.lock.json").unlink()
        status, envelope = self.invoke("lock", str(self.component))
        self.assertEqual(status, 0, envelope)
        nodes = json.loads((self.component / "component.lock.json").read_text())[
            "nodes"
        ]
        sourced = [node for node in nodes if node["revision"]["repository_sources"]]
        self.assertTrue(sourced)
        for node in sourced:
            [source] = node["revision"]["repository_sources"]
            self.assertEqual(source["dependency"]["dependency_id"], "portable-lib")
            self.assertEqual(source["resolved_commit"], vendor.checkout.resolved_commit)
        [root] = [
            node
            for node in nodes
            if node["revision"]["coordinate"]["name"] == "hello-component"
        ]
        specification = root["revision"]["specification_set_identity"]
        # The added integration contract changes the locked specification set;
        # the reviewed expected results are unchanged, so rebind the oracle.
        oracle_path = (
            self.project / "litai/verification/acceptance/hello-component.json"
        )
        oracle = json.loads(oracle_path.read_text())
        oracle["specification_set_identity"] = (
            f"{specification['algorithm']}:{specification['digest']}"
        )
        oracle_path.write_text(json.dumps(oracle, indent=2) + "\n")
        status, envelope = self.invoke(
            "project", "documentation-review", str(self.project), "--record"
        )
        self.assertEqual(status, 0, envelope)
        self.sdk.transport.clear()
        self.sdk.verification_transport.clear()

    def _author_repository_source(self) -> None:
        (self.component / "integration.md").write_bytes(CONTRACT)
        interface = ContentIdentity(
            HashAlgorithm.SHA256, hashlib.sha256(CONTRACT).hexdigest()
        )
        layout = self.vendor.layout
        surface = dataclasses.replace(
            layout.import_surface,
            capabilities=tuple(
                dataclasses.replace(item, interface_identity=interface)
                for item in layout.import_surface.capabilities
            ),
        )
        recipe = NativeSdkBuildRecipe(
            dependency().dependency_id,
            dataclasses.replace(layout, import_surface=surface),
            tuple(self.vendor.tools),
            self.vendor.plan.commands,
        )
        path = self.component / "component.md"
        document, body = parse_authoring_markdown(path.read_bytes(), source=str(path))
        selected = dataclasses.replace(
            dependency(),
            revision_selector=RepositoryRevisionSelector(
                RepositoryRevisionKind.COMMIT, self.vendor.checkout.resolved_commit
            ),
        ).to_dict()
        selected.pop("schema")
        selected["integration_contract"] = {
            "kind": "integration-contract",
            "uri": "integration.md",
            "pin": None,
        }
        document["source_dependencies"] = [selected]
        path.write_bytes(render_authoring_markdown(document, body))
        self.recipe_path = self.project / "litai/flavors/lang-python/sdk-recipe.json"
        self.recipe_path.write_text(json.dumps(recipe.to_dict(), indent=2) + "\n")
        flavor = self.recipe_path.parent / "flavor.md"
        document, body = parse_authoring_markdown(
            flavor.read_bytes(), source=str(flavor)
        )
        document["contributions"].append(
            {
                "contribution_id": "fixture-native-sdk",
                "kind": "builder",
                "merge_operator": "exact-singleton",
                "slot": "native-sdk:" + recipe.dependency_id,
                "content": {
                    "kind": "native-sdk-build-recipe",
                    "uri": "sdk-recipe.json",
                },
            }
        )
        flavor.write_bytes(render_authoring_markdown(document, body))

    def invoke(self, *arguments: str) -> tuple[int, dict]:
        """The shared harness, plus the same driver seam for the SDK owners."""

        def resolved(driver):
            return resolve_standard_project_lifecycle_driver(
                driver, distribution_observer=lambda: self.distribution
            )

        with contextlib.ExitStack() as stack:
            for module in (
                "literate_ai.cli.native_sdk_products",
                "literate_ai.adapters.native_sdk_completion_producer",
                "literate_ai.adapters.native_sdk_completion_packet",
            ):
                stack.enter_context(
                    patch(
                        module + ".resolve_standard_project_lifecycle_driver", resolved
                    )
                )
            return super().invoke(*arguments)

    @contextlib.contextmanager
    def observe_sdk(self, *, reuse_borrow=None):
        """Wrap the real SDK owners; every wrapper delegates unchanged."""

        seen = self.sdk
        run = native_sdk_build.run_bounded_process
        call = NativeSdkProjectAcquisition.__call__
        borrow = lifecycle_lock_module.borrow_project_lifecycle_lock
        reuse = rebuild_cli.require_original_native_sdk_inputs

        def observed_run(command, **kwargs):
            seen.native.append(tuple(command)[:3])
            return run(command, **kwargs)

        def observed_call(acquisition, snapshot):
            seen.acquiring = True
            try:
                inputs = call(acquisition, snapshot)
            finally:
                seen.acquiring = False
            seen.acquired.append(inputs)
            return inputs

        @contextlib.contextmanager
        def observed_borrow(root, *, operation):
            selected = (
                reuse_borrow
                if reuse_borrow is not None and operation == "sdk-reuse"
                else borrow
            )
            with selected(root, operation=operation) as owner:
                seen.borrows.append((operation, owner))
                yield owner

        def observed_reuse(inputs, snapshot, **kwargs):
            result = reuse(inputs, snapshot, **kwargs)
            seen.reused.append(result)
            return result

        with (
            patch.object(native_sdk_build, "run_bounded_process", observed_run),
            patch.object(NativeSdkProjectAcquisition, "__call__", observed_call),
            patch.object(
                lifecycle_lock_module, "borrow_project_lifecycle_lock", observed_borrow
            ),
            patch.object(rebuild_cli, "borrow_project_lifecycle_lock", observed_borrow),
            patch.object(
                rebuild_cli, "require_original_native_sdk_inputs", observed_reuse
            ),
        ):
            yield seen

    def generate(self, label: str, *extra: str) -> tuple[int, dict]:
        return self.invoke(
            "generate",
            str(self.component),
            "--output",
            str(self.root / "build" / f"generated-{label}"),
            "--admit",
            "--source-test-command",
            SOURCE_CHECK,
            *extra,
        )

    def continued(self, label: str, *, reuse_borrow=None):
        with self.observe_sdk(reuse_borrow=reuse_borrow), observe_owners() as seen:
            status, envelope = self.generate(
                label, "--rebuild-after-admit", "--allow-host-execution"
            )
        return status, envelope, seen

    def require_one_real_sdk_build(self) -> None:
        cmake = shutil.which("cmake")
        self.assertEqual(
            [command[1:] for command in self.sdk.native],
            [("-S", "."), ("--build", "_build")],
        )
        self.assertEqual(
            {os.path.realpath(command[0]) for command in self.sdk.native},
            {os.path.realpath(cmake)},
        )
        [inputs] = self.sdk.acquired
        self.assertIsNotNone(inputs)
        # The acquisition fetched the locked commit through real git.
        self.assertTrue(self.sdk.transport)
        self.assertTrue(
            any("fetch" in command for command in self.sdk.transport), self.sdk
        )

    def require_nothing_fetched_built_or_published(self) -> None:
        self.assertEqual(self.sdk.transport, [])
        self.assertEqual(self.sdk.native, [])
        self.assertEqual(self.sdk.acquired, [])
        self.assertEqual(self.accepted_entries(), ())

    def require_refused_after_admission(self, status, envelope, seen, codes):
        self.assertNotEqual(status, 0, envelope)
        self.assertIn(envelope["error"]["code"], codes, envelope)
        [published] = seen.publications
        self.assertIn("source admission completed", envelope["error"]["message"])
        self.assertIn(published, envelope["error"]["message"])
        # Only the admission is published; it is not rolled back.
        [entry] = self.accepted_entries()
        self.assertEqual(entry.membership.identity.uri, published)
        self.require_one_real_sdk_build()
        self.assertEqual(self.sdk.reused, [])
        self.assertEqual(len(seen.generated_nodes), 1)
        self.assertEqual(seen.locks, ["rebuild"])


class RealRepositorySdkContinuationTests(_RealSdkContinuation):
    def test_one_owner_builds_once_and_the_continuation_reuses_the_sdk(self):
        status, envelope, seen = self.continued("owner")
        self.assertEqual(status, 0, envelope)
        result = envelope["result"]
        rebuilt = result["admitted_rebuild"]
        self.assertTrue(rebuilt["passed"], rebuilt)
        [admission] = result["source_admissions"]
        # One real SDK build, by the producer, under the one lifecycle lock.
        self.require_one_real_sdk_build()
        [inputs] = self.sdk.acquired
        self.assertEqual(seen.locks, ["rebuild"])
        [(acquired, producer_owner), (reused, continuation_owner)] = self.sdk.borrows
        self.assertEqual((acquired, reused), ("sdk-acquisition", "sdk-reuse"))
        self.assertIs(producer_owner, continuation_owner)
        # The continuation reused exactly the original live inputs.
        self.assertEqual(len(self.sdk.reused), 1)
        self.assertIs(self.sdk.reused[0], inputs)
        identities = native_sdk_generation_identities(inputs, inputs.snapshot)
        [(revision, sdk_inputs)] = identities.items()
        self.assertTrue(sdk_inputs)
        # Generation and admission ran once; the continuation regenerated
        # nothing and its plan and key (which bind the SDK input identities)
        # equal the producer's.
        self.assertEqual(len(seen.generated_nodes), 1)
        self.assertEqual(seen.admission_calls, ["admit", "prepare"])
        self.assertEqual(seen.publications, [admission["membership_identity"]])
        [generate_nodes] = seen.generated_nodes
        [_, continued_nodes] = seen.prepared_nodes
        self.assertEqual(
            {uri: (n["plan"], n["key"]) for uri, n in generate_nodes.items()},
            {uri: (n["plan"], n["key"]) for uri, n in continued_nodes.items()},
        )
        self.assertEqual(admission["component_revision"], revision)
        components = [
            item for layer in rebuilt["dag"]["layers"] for item in layer["components"]
        ]
        self.assertEqual([item["revision"] for item in components], [revision])
        self.assertEqual({item["source"] for item in components}, {"reused"})
        # The generated program calls the native SDK on every run, so passing
        # generated tests, execution and independent acceptance used it.
        program = (self.root / "build" / "generated-owner").rglob("main.py")
        self.assertTrue(
            any("import vendor_math" in path.read_text() for path in program)
        )
        self.assertGreater(rebuilt["test_summary"]["passed"], 0, rebuilt)
        # Its execute command binds scoped SDK custody, so no durable
        # invocation is claimed.
        self.assertNotIn("execution_command", rebuilt)

    def test_continuation_borrow_from_a_non_owner_is_refused(self):
        borrow = lifecycle_lock_module.borrow_project_lifecycle_lock

        def foreign_borrow(root, *, operation):
            raised: list[BaseException] = []

            def enter():
                try:
                    with borrow(root, operation=operation):
                        pass
                except BaseException as exc:  # noqa: BLE001 - relayed below
                    raised.append(exc)

            thread = threading.Thread(target=enter)
            thread.start()
            thread.join()

            @contextlib.contextmanager
            def relayed():
                if raised:
                    raise raised[0]
                raise AssertionError("a foreign thread borrowed the lifecycle lock")
                yield

            return relayed()

        status, envelope, seen = self.continued(
            "non-owner", reuse_borrow=foreign_borrow
        )
        self.require_refused_after_admission(
            status, envelope, seen, {"lifecycle.owner_required"}
        )

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor recycling control")
    def test_continuation_borrow_after_descriptor_recycle_is_refused(self):
        from tests.critical.test_lifecycle_lock_owner import _lock_references, _recycle

        borrow = lifecycle_lock_module.borrow_project_lifecycle_lock

        def stale_borrow(root, *, operation):
            owner = current_lifecycle_owner(root)
            self.assertIsNotNone(owner)
            for descriptor in _lock_references(owner.lock_path):
                _recycle(descriptor, owner.lock_path)
            return borrow(root, operation=operation)

        status, envelope, seen = self.continued("stale", reuse_borrow=stale_borrow)
        self.require_refused_after_admission(
            status,
            envelope,
            seen,
            {"lifecycle.owner_required", "lifecycle.owner_lost"},
        )

    def test_continuation_without_the_original_sdk_inputs_never_builds(self):
        from literate_ai.adapters import admitted_source_dispatch

        continuation = admitted_source_dispatch.AdmittedRebuildContinuation

        def without_inputs(handoff, schedule, entries, _inputs=None):
            return continuation(handoff, schedule, entries)

        with patch.object(
            admitted_source_dispatch, "AdmittedRebuildContinuation", without_inputs
        ):
            status, envelope, seen = self.continued("no-inputs")
        self.require_refused_after_admission(
            status, envelope, seen, {"admission_dispatch.native_sdk_inputs_missing"}
        )

    def test_recipe_drift_after_acquisition_refuses_the_continuation(self):
        original = rebuild_cli.FilesystemLockedGenerationApplicationAdapter
        recipe = self.recipe_path
        drifted = []

        class DriftBeforeContinuation(original):
            def prepare(self, request):
                recipe.write_bytes(recipe.read_bytes() + b" ")
                drifted.append(True)
                return super().prepare(request)

        with patch.object(
            rebuild_cli,
            "FilesystemLockedGenerationApplicationAdapter",
            DriftBeforeContinuation,
        ):
            status, envelope, seen = self.continued("recipe-drift")
        self.assertEqual(drifted, [True])
        self.require_refused_after_admission(
            status, envelope, seen, {RECIPE_DRIFT_CODE}
        )

    def test_producer_without_a_lock_owner_is_refused_before_any_build(self):
        with (
            patch.object(
                lifecycle_lock_module,
                "project_lifecycle_lock",
                lambda *_args, **_kwargs: contextlib.nullcontext(),
            ),
            self.observe_sdk(),
        ):
            status, envelope = self.generate(
                "producer-non-owner", "--rebuild-after-admit", "--allow-host-execution"
            )
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(envelope["error"]["code"], "lifecycle.owner_required")
        self.require_nothing_fetched_built_or_published()


class RealRepositorySdkRefusalTests(_RealSdkContinuation):
    """Missing acknowledgement or authority, or recipe drift, refuse first."""

    def refused_before_effects(self, label: str, code: str, *extra: str) -> None:
        with self.observe_sdk(), observe_owners() as seen:
            status, envelope = self.generate(label, *extra)
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(envelope["error"]["code"], code, envelope)
        self.require_nothing_fetched_built_or_published()
        self.assertEqual(seen.generated_nodes, [])
        self.assertEqual(seen.admission_calls, [])

    def test_missing_acknowledgement_refuses_before_effects(self):
        self.refused_before_effects(
            "unacknowledged", "native_sdk.host_build_not_acknowledged"
        )

    def test_stale_authority_refuses_before_effects(self):
        guide = self.project / "litai/docs/user/bootstrap.md"
        guide.write_text(guide.read_text() + "\nUnreviewed.\n")
        self.refused_before_effects(
            "stale-authority",
            "project.documentation_authority_review_stale",
            "--allow-host-execution",
        )

    def test_recipe_drift_refuses_before_effects(self):
        self.recipe_path.write_bytes(self.recipe_path.read_bytes() + b" ")
        self.refused_before_effects(
            "recipe-drift", RECIPE_DRIFT_CODE, "--allow-host-execution"
        )


class _RealSdkBuildRun(_RealSdkContinuation):
    """Shared public build/run helpers; defines no tests itself."""

    EXPORT_KEYS = {
        "schema",
        "completion",
        "consumer_revision",
        "target_identity",
        "command_contract_identity",
        "argv",
        "tool",
    }

    def build_product(self) -> dict:
        with self.observe_sdk(), observe_owners() as seen:
            status, envelope = self.invoke(
                "build",
                SAMPLE,
                "--project",
                str(self.project),
                "--allow-host-execution",
            )
        self.assertEqual(status, 0, envelope)
        self.assertTrue(envelope["result"]["passed"], envelope)
        # One SDK build under the one build lock; the rebuild reused the inputs.
        self.require_one_real_sdk_build()
        [inputs] = self.sdk.acquired
        self.assertEqual(seen.locks, ["build"])
        operations = [operation for operation, _owner in self.sdk.borrows]
        self.assertEqual(operations[0], "sdk-acquisition")
        self.assertEqual(set(operations[1:]), {"sdk-reuse"})
        self.assertEqual(len({id(owner) for _op, owner in self.sdk.borrows}), 1)
        self.assertTrue(self.sdk.reused)
        self.assertTrue(all(item is inputs for item in self.sdk.reused))
        [record_path] = self.project.rglob("generated/artifacts/*/execution.json")
        self.record_path = record_path
        record = json.loads(record_path.read_text())
        self.assertEqual(record["argv"], [])
        self.assertEqual(record["environment"], {})
        native = record["native_sdk_execution"]
        self.assertEqual(set(native), self.EXPORT_KEYS)
        self.assertEqual(set(native["completion"]), {"identity", "size"})
        self.assertIn("{native_sdk_inputs}", native["argv"])
        flattened = json.dumps(native)
        for marker in (
            ".native-sdk-execution-",
            ".packaged-sdk-",
            ".litai-run-sdk-",
            "native-sdk-cache",
            str(self.root / "obj"),
        ):
            self.assertNotIn(marker, flattened)
        # The original scope and the vendor checkout are gone before any run.
        self.vendor.remove_source()
        self.sdk = SdkObservation()
        self.revocations = self.root / "sdk-revocations.json"
        self.write_revocations(())
        return native

    def write_revocations(self, authorization_ids) -> None:
        from literate_ai.security import AuthorizationRevocationSet

        state = AuthorizationRevocationSet()
        for authorization_id in authorization_ids:
            state = state.revoke(
                authorization_id, actor="operator", reason="control revocation"
            )
        self.revocations.write_text(json.dumps(state.to_dict()))

    def run_product(self, *extra: str) -> tuple[int, dict]:
        with self.observe_sdk(), observe_owners() as seen:
            status, envelope = self.invoke(
                "run", SAMPLE, "--project", str(self.project), *extra
            )
        # A run never fetches, builds, generates or admits.
        self.assertEqual(self.sdk.transport, [])
        self.assertEqual(self.sdk.verification_transport, [])
        self.assertEqual(self.sdk.native, [])
        self.assertEqual(self.sdk.acquired, [])
        self.assertEqual(seen.generated_nodes, [])
        self.assertEqual(seen.admission_calls, [])
        return status, envelope

    def refused(self, code: str, *extra: str) -> None:
        status, envelope = self.run_product(*extra)
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(envelope["error"]["code"], code, envelope)

    def run_with_revocations(self) -> tuple[int, dict]:
        return self.run_product("--sdk-revocations", str(self.revocations))

    def cas(self) -> Path:
        cas = self.root / "build" / "native-sdk-cache" / "cas" / "blobs" / "sha256"
        self.assertTrue(cas.is_dir(), cas)
        return cas

    def native_library_blob(self) -> Path:
        blobs = [
            path
            for path in self.cas().rglob("*")
            if path.is_file() and path.read_bytes()[:4] == b"\x7fELF"
        ]
        self.assertTrue(blobs)
        return blobs[0]


class RealRepositorySdkBuildRunTests(_RealSdkBuildRun):
    """Public `litai build`, then `litai run` after the original scope closed."""

    def test_build_then_run_calls_the_sdk_after_scope_closure(self):
        self.build_product()
        self.refused("run.sdk_revocations_required")
        status, envelope = self.run_with_revocations()
        self.assertEqual(status, 0, envelope)
        result = envelope["result"]
        self.assertEqual(result["exit_status"], 0, result)
        oracle = json.loads(
            (
                self.project / "litai/verification/acceptance/hello-component.json"
            ).read_text()
        )
        self.assertEqual(
            json.loads(result["stdout"]), oracle["cases"][0]["expected_result"]
        )
        # The program imports and calls the native SDK on every run.
        [program] = [
            path
            for path in self.project.rglob("generated/artifacts/*/*")
            if path.name != "execution.json"
        ]
        self.assertIn("import vendor_math", program.read_text())
        self.assertFalse(list(self.root.rglob(".litai-run-sdk-*")))

    def test_invalid_current_revocations_refuse(self):
        self.build_product()
        self.revocations.write_text("not a revocation set")
        self.refused(
            "run.sdk_revocations_invalid", "--sdk-revocations", str(self.revocations)
        )

    def test_missing_sdk_resource_refuses(self):
        self.build_product()
        self.native_library_blob().unlink()
        status, envelope = self.run_with_revocations()
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(
            envelope["error"]["code"], "run.native_sdk_completion_invalid", envelope
        )

    def test_drifted_sdk_resource_refuses(self):
        self.build_product()
        blob = self.native_library_blob()
        content = bytearray(blob.read_bytes())
        content[-1] ^= 0xFF
        blob.chmod(0o644)
        blob.write_bytes(bytes(content))
        status, envelope = self.run_with_revocations()
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(
            envelope["error"]["code"], "run.native_sdk_completion_invalid", envelope
        )

    def test_revoked_sdk_build_authorization_refuses(self):
        native = self.build_product()
        digest = native["completion"]["identity"].split(":", 1)[1]
        packet = json.loads((self.cas() / digest[:2] / digest).read_bytes())
        grants = []
        for row in packet["builds"]:
            grant = row["resolution"]["approval"]["authorization"]["digest"]
            grants.append(
                json.loads((self.cas() / grant[:2] / grant).read_bytes())[
                    "authorization_id"
                ]
            )
        self.write_revocations(grants)
        status, envelope = self.run_with_revocations()
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(
            envelope["error"]["code"], "run.native_sdk_authorization_revoked", envelope
        )

    def test_changed_export_record_refuses(self):
        native = self.build_product()
        original = self.record_path.read_text()

        def changed(mutate):
            record = json.loads(original)
            mutate(record["native_sdk_execution"])
            self.record_path.write_text(json.dumps(record))

        index = next(
            index
            for index, item in enumerate(native["argv"])
            if not item.startswith("{") and index > 0
        )
        cases = (
            (
                "template",
                lambda value: value["argv"].__setitem__(index, "changed-token"),
                "run.native_sdk_command_changed",
            ),
            (
                "consumer",
                lambda value: value.__setitem__(
                    "consumer_revision", "sha256:" + "0" * 64
                ),
                "run.native_sdk_command_changed",
            ),
            (
                "tool",
                lambda value: value["tool"].__setitem__(
                    "identity", "sha256:" + "1" * 64
                ),
                "run.native_sdk_tool_changed",
            ),
            (
                "temporary path",
                lambda value: value["tool"].__setitem__(
                    "executable",
                    str(self.root / ".native-sdk-execution-x" / "python"),
                ),
                "artifact_export.native_sdk_value_invalid",
            ),
            (
                "grant object",
                lambda value: value.__setitem__("grant", {"authorization_id": "x"}),
                "artifact_export.invalid",
            ),
        )
        for label, mutate, code in cases:
            with self.subTest(label):
                changed(mutate)
                status, envelope = self.run_with_revocations()
                self.assertNotEqual(status, 0, envelope)
                self.assertEqual(envelope["error"]["code"], code, envelope)
        self.record_path.write_text(original)
        status, envelope = self.run_with_revocations()
        self.assertEqual(status, 0, envelope)


class RealRepositorySdkHealthOrderTests(_RealSdkBuildRun):
    """Worker health on hold stops build and run before any new SDK work."""

    def hold(self):
        from literate_ai.cli.errors import CliFailure

        calls = []

        def held(*_args, **_kwargs):
            calls.append(None)
            raise CliFailure("execution.worker_health_hold", "control holds new work")

        return calls, patch(
            "literate_ai.cli.build_run.admit_execution_worker_health", held
        )

    def test_build_under_health_hold_acquires_and_builds_nothing(self):
        calls, held = self.hold()
        with held, self.observe_sdk():
            status, envelope = self.invoke(
                "build",
                SAMPLE,
                "--project",
                str(self.project),
                "--allow-host-execution",
            )
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(envelope["error"]["code"], "execution.worker_health_hold")
        self.assertEqual(len(calls), 1)
        self.assertEqual(self.sdk.acquired, [])
        self.assertEqual(self.sdk.native, [])
        self.assertEqual(self.sdk.transport, [])
        self.assertEqual(self.sdk.verification_transport, [])
        self.assertEqual(self.sdk.borrows, [])
        self.assertFalse(
            list(self.project.rglob("generated/artifacts/*/execution.json"))
        )

    def test_run_under_health_hold_reopens_nothing(self):
        from literate_ai.adapters.native_sdk_consumer import NativeSdkConsumerInputs

        self.build_product()
        reopened = []
        original = NativeSdkConsumerInputs._open_authored_completion.__func__

        def observed(cls, *args, **kwargs):
            reopened.append(None)
            return original(cls, *args, **kwargs)

        calls, held = self.hold()
        with (
            held,
            patch.object(
                NativeSdkConsumerInputs,
                "_open_authored_completion",
                classmethod(observed),
            ),
        ):
            status, envelope = self.run_with_revocations()
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(envelope["error"]["code"], "execution.worker_health_hold")
        self.assertEqual(len(calls), 1)
        self.assertEqual(reopened, [])


class RealRepositorySdkDependencyDurableTests(_RealSdkBuildRun):
    """An SDK that serves only a dependency keeps the root's durable command.

    The repository source and the SDK-consuming program belong to a generation
    dependency; the root's own EXECUTE command binds no SDK inputs, so its
    export keeps the ordinary durable command plus the completion reference a
    later run reopens only to replan.
    """

    def _author_repository_source(self) -> None:
        super()._author_repository_source()
        root = self.component
        dependency_root = self.project / "litai/components/sdk-core"
        dependency_root.mkdir(parents=True)
        for name in ("component.md", "integration.md"):
            (dependency_root / name).write_bytes((root / name).read_bytes())
        (root / "integration.md").unlink()
        interface = dependency_root / "interfaces" / "sdk-core.md"
        interface.parent.mkdir()
        interface.write_text("# sdk-core\n\nThe example.sdk-core capability.\n")
        path = dependency_root / "component.md"
        document, body = parse_authoring_markdown(path.read_bytes(), source=str(path))
        document["display_name"] = "sdk-core"
        document["sample"] = False
        document["provides"] = [
            *document["provides"],
            {
                "name": "example.sdk-core",
                "version": "1.0.0",
                "interface": {"uri": "interfaces/sdk-core.md", "pin": None},
            },
        ]
        path.write_bytes(render_authoring_markdown(document, body))
        path = root / "component.md"
        document, body = parse_authoring_markdown(path.read_bytes(), source=str(path))
        document["source_dependencies"] = []
        document["requires"] = [
            {
                "requirement_id": "sdk-core",
                "capability": "example.sdk-core",
                "version_range": ">=1,<2",
                "dependency_kind": "generation",
                "optional": False,
                "constraints": [],
            }
        ]
        path.write_bytes(render_authoring_markdown(document, body))

    def lock_root_node(self):
        nodes = json.loads((self.component / "component.lock.json").read_text())[
            "nodes"
        ]
        [root] = [
            node
            for node in nodes
            if node["revision"]["coordinate"]["name"] == "hello-component"
        ]
        [dependency_node] = [
            node
            for node in nodes
            if node["revision"]["coordinate"]["name"] == "sdk-core"
        ]
        self.assertEqual(root["revision"]["repository_sources"], [])
        self.assertTrue(dependency_node["revision"]["repository_sources"])
        return root

    def test_build_keeps_the_durable_command_and_run_replans(self):
        with self.observe_sdk(), observe_owners() as seen:
            status, envelope = self.invoke(
                "build",
                SAMPLE,
                "--project",
                str(self.project),
                "--allow-host-execution",
            )
        self.assertEqual(status, 0, envelope)
        self.require_one_real_sdk_build()
        self.assertEqual(seen.locks, ["build"])
        [record_path] = self.project.rglob("generated/artifacts/*/execution.json")
        record = json.loads(record_path.read_text())
        self.assertTrue(record["argv"])
        self.assertNotIn("native_sdk_execution", record)
        self.assertEqual(
            set(record["native_sdk_completion"]), {"schema", "identity", "size"}
        )
        self.vendor.remove_source()
        self.sdk = SdkObservation()
        self.revocations = self.root / "sdk-revocations.json"
        self.write_revocations(())
        self.refused("run.sdk_revocations_required")
        status, envelope = self.run_with_revocations()
        self.assertEqual(status, 0, envelope)
        self.assertEqual(envelope["result"]["exit_status"], 0, envelope)
        oracle = json.loads(
            (
                self.project / "litai/verification/acceptance/hello-component.json"
            ).read_text()
        )
        self.assertEqual(
            json.loads(envelope["result"]["stdout"]),
            oracle["cases"][0]["expected_result"],
        )


class RealRepositorySdkSharedConsumersTests(_RealSdkContinuation):
    """Two runtime SDK consumers share one SDK acquisition and continuation.

    The root and a generation dependency both declare the same locked
    repository source, and both generated programs call the native SDK on every
    run. One public `generate --admit --rebuild-after-admit` acquires the SDK
    inputs for both consumers in one acquisition (the existing owner builds one
    product per consumer selection inside it), admits both members, and the
    continuation reuses exactly those live inputs for both nodes.
    """

    def _author_repository_source(self) -> None:
        super()._author_repository_source()
        root = self.component
        peer = self.project / "litai/components/sdk-peer"
        peer.mkdir(parents=True)
        for name in ("component.md", "integration.md"):
            (peer / name).write_bytes((root / name).read_bytes())
        interface = peer / "interfaces" / "sdk-peer.md"
        interface.parent.mkdir()
        interface.write_text("# sdk-peer\n\nThe example.sdk-peer capability.\n")
        path = peer / "component.md"
        document, body = parse_authoring_markdown(path.read_bytes(), source=str(path))
        document["display_name"] = "sdk-peer"
        document["sample"] = False
        document["provides"] = [
            *document["provides"],
            {
                "name": "example.sdk-peer",
                "version": "1.0.0",
                "interface": {"uri": "interfaces/sdk-peer.md", "pin": None},
            },
        ]
        path.write_bytes(render_authoring_markdown(document, body))
        path = root / "component.md"
        document, body = parse_authoring_markdown(path.read_bytes(), source=str(path))
        document["requires"] = [
            {
                "requirement_id": "sdk-peer",
                "capability": "example.sdk-peer",
                "version_range": ">=1,<2",
                "dependency_kind": "generation",
                "optional": False,
                "constraints": [],
            }
        ]
        path.write_bytes(render_authoring_markdown(document, body))

    def test_two_runtime_consumers_share_one_acquisition_and_continuation(self):
        status, envelope, seen = self.continued("shared-sdk")
        self.assertEqual(status, 0, envelope)
        result = envelope["result"]
        rebuilt = result["admitted_rebuild"]
        self.assertTrue(rebuilt["passed"], rebuilt)
        # One acquisition covering both consumers, under one lifecycle lock.
        [inputs] = self.sdk.acquired
        self.assertEqual(seen.locks, ["rebuild"])
        identities = native_sdk_generation_identities(inputs, inputs.snapshot)
        self.assertEqual(len(identities), 2)
        self.assertTrue(all(identities.values()))
        # The existing owner builds one product per consumer selection (each
        # build plan binds its consumer revision); both builds ran inside the
        # one acquisition, and nothing was built again afterwards.
        self.assertEqual(
            [command[1:] for command in self.sdk.native],
            [("-S", "."), ("--build", "_build")] * 2,
        )
        # The continuation reused exactly the same live inputs for both nodes.
        operations = [operation for operation, _owner in self.sdk.borrows]
        self.assertEqual(operations, ["sdk-acquisition", "sdk-reuse"])
        self.assertEqual(len({id(owner) for _op, owner in self.sdk.borrows}), 1)
        [reused] = self.sdk.reused
        self.assertIs(reused, inputs)
        # Both consumers were generated once, admitted once and reused once.
        admissions = result["source_admissions"]
        self.assertEqual(len(admissions), 2)
        self.assertEqual(
            {item["component_revision"] for item in admissions}, set(identities)
        )
        self.assertEqual(len(seen.generated_nodes), 1)
        self.assertEqual(len(seen.restored), 2)
        self.assertEqual(len(seen.worker_checks), 2)
        nodes = [
            item for layer in rebuilt["dag"]["layers"] for item in layer["components"]
        ]
        self.assertEqual({item["revision"] for item in nodes}, set(identities))
        self.assertEqual({item["source"] for item in nodes}, {"reused"})
        # Both generated programs call the native SDK.
        programs = [
            path.read_text()
            for path in (self.root / "build" / "generated-shared-sdk").rglob("main.py")
        ]
        self.assertEqual(sum("import vendor_math" in text for text in programs), 2)


class RealRepositorySdkLibraryTests(_RealSdkBuildRun):
    """A library root that consumes the real SDK keeps the library export.

    The root is an importable Python library (native Python profile; the
    build-make profile cannot export a Python library directory). Every locked
    symbol calls the native SDK, so the generated tests and the verifier-owned
    acceptance harness both run through the real SDK runtime.
    """

    HARNESS = b"""import importlib, json, pathlib, sys
export, surface, cases = sys.argv[1], json.loads(sys.argv[2]), json.loads(sys.argv[3])
sys.path.insert(0, str(pathlib.Path(export) / "source"))
imports = {item["capability"]: item for item in surface["capabilities"]}
rows = []
for case in cases:
    item = imports[case["capability"]]
    module = importlib.import_module(item["module"])
    result = getattr(module, item["symbols"][0])(*case["arguments"])
    rows.append(
        {"case_id": case["case_id"], "capability": case["capability"], "result": result}
    )
print(json.dumps({"schema": "literate-ai/library-acceptance-results@1", "cases": rows}))
"""

    def _author_repository_source(self) -> None:
        super()._author_repository_source()
        project_file = self.project / "litai/literate.project.json"
        definition = json.loads(project_file.read_text())
        definition["default_flavor_selectors"] = [
            item
            for item in definition["default_flavor_selectors"]
            if "build-make" not in item
        ]
        project_file.write_text(json.dumps(definition, indent=2) + "\n")
        interfaces = self.component / "interfaces"
        interfaces.mkdir()
        (interfaces / "portable.md").write_text(
            "# Portable\n\nportable_json(value) returns value times three.\n"
        )
        (interfaces / "scale.md").write_text(
            "# Scale\n\nscale(value) returns value times three.\n"
        )
        path = self.component / "component.md"
        document, body = parse_authoring_markdown(path.read_bytes(), source=str(path))
        document["kind"] = "library"
        document["entrypoints"] = []
        document["provides"] = [
            {
                "name": "application.portable-json",
                "version": "1.0.0",
                "interface": {"uri": "interfaces/portable.md", "pin": None},
            },
            {
                "name": "hello-component.scale",
                "version": "1.0.0",
                "interface": {"uri": "interfaces/scale.md", "pin": None},
            },
        ]
        path.write_bytes(render_authoring_markdown(document, body))

    def write_library_oracle(self) -> None:
        from literate_ai.adapters.locked_generation_authority import (
            FilesystemLockedGenerationAuthorityReader,
        )
        from literate_ai.application.library_artifacts import (
            project_library_import_surface,
        )
        from literate_ai.projects import load_project

        project = load_project(self.project)
        snapshot = FilesystemLockedGenerationAuthorityReader(
            replay_repository_sources=True
        ).read(
            self.component,
            target_name="host",
            flavor_selectors=project.flavor_selectors_for(self.component, ()),
            flavor_roots=project.roots("flavor"),
        )
        (node,) = snapshot.authority.lock.nodes
        surface = project_library_import_surface(
            node.revision.coordinate.name,
            "python",
            tuple(
                (item.capability, item.interface_identity)
                for item in node.interface_bindings
            ),
            declarations=node.revision.definition.library_imports,
        )
        acceptance = self.project / "litai/verification/acceptance"
        (acceptance / "harness.py").write_bytes(self.HARNESS)
        (acceptance / "hello-component.json").write_text(
            json.dumps(
                {
                    "schema": "literate-ai/library-acceptance-oracle@1",
                    "component": node.revision.coordinate.name,
                    "specification_set_identity": (
                        node.revision.specification_set_identity.uri
                    ),
                    "public_interface_identities": sorted(
                        item.identity.uri for item in node.revision.public_interfaces
                    ),
                    "import_surface_identity": surface.identity.uri,
                    "language": "python",
                    "harness": "harness.py",
                    "harness_identity": "sha256:"
                    + hashlib.sha256(self.HARNESS).hexdigest(),
                    "cases": [
                        {
                            "case_id": "scale",
                            "capability": "hello-component.scale",
                            "arguments": [4],
                            "expected_result": 12,
                        }
                    ],
                }
            )
        )
        status, envelope = self.invoke(
            "project", "documentation-review", str(self.project), "--record"
        )
        self.assertEqual(status, 0, envelope)

    def test_sdk_library_root_builds_and_keeps_its_library_export(self):
        self.write_library_oracle()
        with self.observe_sdk(), observe_owners() as seen:
            status, envelope = self.invoke(
                "build",
                SAMPLE,
                "--project",
                str(self.project),
                "--allow-host-execution",
            )
        self.assertEqual(status, 0, envelope)
        result = envelope["result"]
        self.assertTrue(result["passed"], result)
        self.assertNotIn("run", result)
        self.assertEqual(
            result["library_artifact"]["artifact_export"]["role"], "library"
        )
        # One real SDK build under the one build lock, reused by the rebuild.
        self.require_one_real_sdk_build()
        [inputs] = self.sdk.acquired
        self.assertEqual(seen.locks, ["build"])
        self.assertTrue(self.sdk.reused)
        self.assertTrue(all(item is inputs for item in self.sdk.reused))
        # The existing library export, with no SDK command or completion record.
        [record_path] = self.project.rglob("generated/artifacts/*/execution.json")
        record = json.loads(record_path.read_text())
        self.assertIn("library_artifact", record)
        self.assertIn("library_identity", record)
        self.assertEqual(record["argv"], [])
        self.assertNotIn("native_sdk_execution", record)
        self.assertNotIn("native_sdk_completion", record)
        [module] = record_path.parent.rglob("hello_component/scale.py")
        self.assertIn("import vendor_math", module.read_text())
        # A library is consumed through its import surface, not run.
        self.vendor.remove_source()
        status, envelope = self.invoke("run", SAMPLE, "--project", str(self.project))
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(envelope["error"]["code"], "run.library_not_executable")


class NativeSdkExportClassificationTests(unittest.TestCase):
    """Which export form an SDK build keeps, from the root's own result.

    A unit control of the classifier; the real SDK-consuming library build is
    RealRepositorySdkLibraryTests.
    """

    def scope(self):
        from literate_ai.cli.native_sdk_products import NativeSdkBuildScope
        from literate_ai.contracts import BlobRef

        return NativeSdkBuildScope(None, BlobRef("a" * 64, 10))

    def test_library_root_keeps_its_library_export(self):
        self.assertEqual(self.scope().export_fields({"library_artifact": {}}), {})

    def test_durable_root_keeps_its_command_with_the_completion(self):
        fields = self.scope().export_fields({"execution_command": {"argv": ["x"]}})
        self.assertEqual(
            fields["native_sdk_completion"],
            {
                "schema": "literate-ai/native-sdk-completion-reference@1",
                "identity": "sha256:" + "a" * 64,
                "size": 10,
            },
        )

    def test_rootless_or_ambiguous_results_refuse(self):
        from literate_ai.cli.errors import CliFailure

        for result, code in (
            ({}, "build.native_sdk_execution_missing"),
            (
                {"native_sdk_execution": {}, "execution_command": {}},
                "build.native_sdk_execution_ambiguous",
            ),
        ):
            with self.subTest(code), self.assertRaises(CliFailure) as refused:
                self.scope().export_fields(result)
            self.assertEqual(refused.exception.code, code)


if __name__ == "__main__":
    unittest.main()

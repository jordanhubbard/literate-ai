"""Unmocked native-cli-application lifecycle and refusal tests (#6 / ADR 0047)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from literate_ai import cli
from literate_ai.adapters.component_acceptance import (
    NATIVE_CLI_SCHEMA,
    ComponentAcceptanceError,
    load_native_cli_acceptance,
    resolve_component_acceptance_oracle,
    root_component_name,
)
from literate_ai.adapters.component_lock_application import (
    current_project_component_locks,
)
from literate_ai.adapters.dependencies import build_cyclonedx_bom
from literate_ai.adapters.lifecycle import (
    LocalStandardLifecycleError,
    local_generated_source_tree_identity,
)
from literate_ai.adapters.locked_generation_authority import (
    FilesystemLockedGenerationAuthorityReader,
)
from literate_ai.adapters.models import CodingCliSelection
from literate_ai.adapters.models.coding_cli import (
    _acceptance_argument_vectors,
    _acceptance_result_shape,
)
from literate_ai.adapters.qualification_capture import QualificationEvidenceRecorder
from literate_ai.adapters.standard_project import (
    PlannedStandardProject,
    StandardProjectExecutionRequest,
    assemble_filesystem_standard_project_runtime,
    project_locked_standard_toolchain_closure,
)
from literate_ai.application.component_execution_planning import (
    plan_component_execution,
)
from literate_ai.contracts import (
    CYCLONEDX_SOURCE_SBOM_PATH,
    NATIVE_CLI_ENTRYPOINT_KIND,
    ContentIdentity,
    CycloneDxLifecycle,
    Entrypoint,
    GeneratedSourceCandidate,
    HashAlgorithm,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.executable_components import (
    ComponentChangeSurface,
    ComponentInvalidationDecision,
    SourceGenerationProvenance,
    SourceGenerationRunOutput,
)
from literate_ai.generated_tests import (
    GENERATED_TEST_SUITE_PATH,
    GENERATED_TEST_SUITE_SCHEMA,
    MAJOR_REBUILD_GENERATION_MODE,
    validate_generated_test_suite,
)
from literate_ai.projects import discover_project


def _find_working_cpp_compiler() -> str | None:
    import subprocess

    candidates: list[str] = []
    if os.environ.get("CXX"):
        candidates.append(os.environ["CXX"])
    for name in ("g++", "c++", "clang++"):
        resolved = shutil.which(name)
        if resolved and resolved not in candidates:
            candidates.append(resolved)
    for candidate in candidates:
        probe = subprocess.run(
            [candidate, "-std=c++17", "-x", "c++", "-c", "-", "-o", os.devnull],
            input=b"#include <cstdlib>\nint main(){return 0;}\n",
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return candidate
    return None


_CPP_COMPILER = _find_working_cpp_compiler()


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _run_cli(argv: list[str]) -> tuple[int, dict[str, object]]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = cli.main(argv)
    raw = stdout.getvalue().strip() or stderr.getvalue().strip()
    return code, json.loads(raw)


def _host_os_flavor() -> str:
    if sys.platform == "darwin":
        return "macos"
    if os.name == "nt":
        return "windows"
    return "linux"


def _native_cli_cpp_source(*, marker: str = "hdTest", rogue: bool = False) -> str:
    rogue_stmt = (
        'std::ofstream("rogue.tmp", std::ios::binary) << "undeclared";' if rogue else ""
    )
    return textwrap.dedent(
        f"""\
        #include <cstdlib>
        #include <filesystem>
        #include <fstream>
        #include <iostream>
        #include <iterator>
        #include <string>
        #include <sys/stat.h>

        int main(int argc, char** argv) {{
            if (argc == 2 && std::string(argv[1]) == "--litai-test") {{
                std::cout
                    << "{{\\"schema\\":\\"literate-ai/generated-test-results@1\\","
                    << "\\"cases\\":["
                    << "{{\\"case_id\\":\\"help-example\\","
                    << "\\"outcome\\":\\"passed\\"}},"
                    << "{{\\"case_id\\":\\"empty-boundary\\","
                    << "\\"outcome\\":\\"passed\\"}},"
                    << "{{\\"case_id\\":\\"bad-argv-invariant\\","
                    << "\\"outcome\\":\\"passed\\"}}"
                    << "]}}\\n";
                return 0;
            }}
            if (argc == 2 && std::string(argv[1]) == "--litai-smoke") {{
                std::cout << "{marker} smoke ok\\n";
                return 0;
            }}
            if (argc == 2 && std::string(argv[1]) == "--help") {{
                std::cout << "{marker} native CLI usage: {marker} <input> <output>\\n";
                return 0;
            }}
            if (argc == 2 && std::string(argv[1]) == "--mutate-fixture") {{
                std::ofstream out("input.bin", std::ios::binary | std::ios::trunc);
                out << "tampered";
                return 0;
            }}
            if (argc == 2 && std::string(argv[1]) == "--flood-stdout") {{
                std::cout << std::string(8192, 'X');
                return 0;
            }}
            if (argc == 2 && std::string(argv[1]) == "--sleep") {{
                volatile unsigned long long spin = 0;
                for (unsigned long long i = 0; i < 9000000000ULL; ++i) {{
                    spin += i;
                }}
                return static_cast<int>(spin & 1ULL);
            }}
            if (argc != 3) {{
                std::cerr << "error: expected <input> <output>\\n";
                return 2;
            }}
            const char* mode = std::getenv("NATIVE_MODE");
            const char* tz = std::getenv("TZ");
            const char* path = std::getenv("PATH");
            const char* leak = std::getenv("LITAI_TEST_AMBIENT_LEAK");
            if (mode == nullptr || std::string(mode) != "acceptance") {{
                std::cerr << "missing declared NATIVE_MODE\\n";
                return 3;
            }}
            if (tz == nullptr || std::string(tz) != "UTC") {{
                std::cerr << "unexpected TZ\\n";
                return 4;
            }}
            if (path != nullptr) {{
                std::cerr << "ambient PATH leaked\\n";
                return 5;
            }}
            if (leak != nullptr) {{
                std::cerr << "ambient env leaked\\n";
                return 6;
            }}
            std::ifstream input(argv[1], std::ios::binary);
            std::string file_bytes(
                (std::istreambuf_iterator<char>(input)),
                std::istreambuf_iterator<char>()
            );
            std::string stdin_bytes(
                (std::istreambuf_iterator<char>(std::cin)),
                std::istreambuf_iterator<char>()
            );
            std::filesystem::path output_path(argv[2]);
            std::filesystem::create_directories(output_path.parent_path());
            ::chmod(output_path.parent_path().c_str(), 0755);
            {{
                std::ofstream output(output_path, std::ios::binary);
                output << file_bytes << ":" << "{marker}:" << stdin_bytes;
            }}
            ::chmod(output_path.c_str(), 0640);
            {rogue_stmt}
            std::cout << "processed " << mode << " {marker}\\n";
            return 0;
        }}
        """
    )


def _content(
    *,
    exact: bytes | None = None,
    contains: tuple[str, ...] = (),
    not_contains: tuple[str, ...] = (),
) -> dict[str, object]:
    return {
        "exact_base64": None if exact is None else _b64(exact),
        "utf8_contains": list(contains),
        "utf8_not_contains": list(not_contains),
    }


def _acceptance_document(
    *,
    component: str,
    entrypoint: str,
    specification_set_identity: str,
    marker: str = "hdTest",
    extra_cases: list[dict[str, object]] | None = None,
    environment: dict[str, str] | None = None,
    stdout_limit_bytes: int = 4096,
) -> dict[str, object]:
    cases: list[dict[str, object]] = [
        {
            "case_id": "help",
            "arguments": ["--help"],
            "stdin_base64": None,
            "expected_exit_code": 0,
            "stdout": _content(
                contains=(f"{marker} native CLI usage",),
                not_contains=("error:",),
            ),
            "stderr": _content(exact=b""),
            "fixtures": [],
            "filesystem": [],
            "timeout_seconds": 10,
        },
        {
            "case_id": "invalid-argv",
            "arguments": ["--unknown-flag"],
            "stdin_base64": None,
            "expected_exit_code": "nonzero",
            "stdout": _content(exact=b""),
            "stderr": _content(contains=("expected <input> <output>",)),
            "fixtures": [],
            "filesystem": [],
            "timeout_seconds": 10,
        },
        {
            "case_id": "process-file",
            "arguments": ["{file:input.bin}", "{work}/results/out.bin"],
            "stdin_base64": _b64(b"\x00stdin\xff"),
            "expected_exit_code": 0,
            "stdout": _content(contains=(f"processed acceptance {marker}",)),
            "stderr": _content(exact=b""),
            "fixtures": [
                {
                    "path": "input.bin",
                    "mode": 0o600,
                    "content_base64": _b64(b"\x01in\x02"),
                }
            ],
            "filesystem": [
                {
                    "path": "results",
                    "kind": "directory",
                    "mode": 0o755,
                    "maximum_bytes": 0,
                    "content": None,
                },
                {
                    "path": "results/out.bin",
                    "kind": "file",
                    "mode": 0o640,
                    "maximum_bytes": 128,
                    "content": _content(
                        exact=(
                            b"\x01in\x02:" + marker.encode("ascii") + b":\x00stdin\xff"
                        )
                    ),
                },
            ],
            "timeout_seconds": 10,
        },
    ]
    if extra_cases:
        cases.extend(extra_cases)
    cases.sort(key=lambda item: str(item["case_id"]))
    return {
        "schema": NATIVE_CLI_SCHEMA,
        "component": component,
        "entrypoint": entrypoint,
        "specification_set_identity": specification_set_identity,
        "environment": (
            {"NATIVE_MODE": "acceptance"} if environment is None else environment
        ),
        "cases": cases,
        "stdout_limit_bytes": stdout_limit_bytes,
        "stderr_limit_bytes": 4096,
        "filesystem_limit_bytes": 65536,
    }


def _write_native_cli_component(
    root: Path,
    *,
    name: str = "hdtest",
    kind: str = "native-cli-application",
    entrypoints_yaml: str | None = None,
    spec_note: str = "Accepts native CLI arguments and writes binary output.",
) -> Path:
    component_dir = root / "litai" / "components" / name
    component_dir.mkdir(parents=True, exist_ok=True)
    if entrypoints_yaml is None:
        entrypoints_yaml = (
            "entrypoints:\n  - name: hdtest\n    kind: native-cli\n    path: hdTest\n"
        )
    content = (
        "---\n"
        "namespace: kit\n"
        "version: 1.0.0\n"
        f"display_name: Hydra {name}\n"
        f"kind: {kind}\n"
        'profiles: ["application", "cpp"]\n'
        "sample: false\n"
        "provides:\n"
        "  - name: application.portable-json\n"
        "    version: 1.0.0\n"
        "requires: []\n"
        "authoring_inputs:\n"
        "  - kind: specification-to-source-skill\n"
        "    uri: litai/skills/specification-to-source/"
        "portable-specification-planning/SKILL.md\n"
        "workflow_definition: litai/workflows/production/staging/dev/workflow.md\n"
        "routing_policy: litai/routing/production/staging/dev/routing.json\n"
        "flavor_slots:\n"
        "  - slot_id: language\n"
        "    axis: implementation.language-ecosystem\n"
        "    cardinality: exactly-one\n"
        "    capability_contract: application.portable-json\n"
        "  - slot_id: os\n"
        "    axis: platform.os\n"
        "    cardinality: exactly-one\n"
        "    capability_contract: application.portable-json\n"
        f"{entrypoints_yaml.strip()}\n"
        "acceptance_contracts: []\n"
        "source_dependencies: []\n"
        "---\n\n"
        f"# {name}\n\n"
        f"{spec_note}\n"
    )
    (component_dir / "component.md").write_text(content, encoding="utf-8")
    return component_dir


def _init_project(root: Path) -> Path:
    project_root = root / "project"
    code, payload = _run_cli(
        [
            "init",
            str(project_root),
            "--project-id",
            "native-cli-fixture",
            "--flavor",
            "lang-cpp",
            "--empty",
            "--json",
        ]
    )
    assert code == 0 and payload["ok"] is True, payload
    return project_root


def _author_and_lock(
    project_root: Path,
    *,
    name: str = "hdtest",
    entrypoints_yaml: str | None = None,
    spec_note: str = "Accepts native CLI arguments and writes binary output.",
) -> tuple[Path, object]:
    component_dir = _write_native_cli_component(
        project_root,
        name=name,
        entrypoints_yaml=entrypoints_yaml,
        spec_note=spec_note,
    )
    code, validate_payload = _run_cli(
        ["project", "validate", str(project_root), "--json"]
    )
    assert code == 0 and validate_payload["ok"] is True, validate_payload
    code, lock_payload = _run_cli(
        [
            "lock",
            str(component_dir),
            "--json",
        ]
    )
    assert code == 0 and lock_payload["ok"] is True, lock_payload
    project = discover_project(project_root)
    assert project is not None
    locks = current_project_component_locks(project)
    lock = next(item for item in locks if root_component_name(item) == name)
    return component_dir, lock


def _local_coding_cli_selection() -> CodingCliSelection:
    executable = Path(sys.executable).resolve(strict=True)
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    return CodingCliSelection("codex", str(executable), f"sha256:{digest}")


class _NativeCliCppGenerator:
    def __init__(self, root_revision: ContentIdentity, cpp_sources: dict[str, str]):
        self.root_revision = root_revision
        self.cpp_sources = cpp_sources

    def __call__(self, prepared) -> SourceGenerationRunOutput:
        root = Path(prepared.workspace.locator)
        root.mkdir(parents=True, exist_ok=True)
        for relative, content in self.cpp_sources.items():
            target = root / "source" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

        recipe = prepared.recipe
        reference = recipe.non_acceptance_document_paths[0]
        suite_content = canonical_json_bytes(
            {
                "schema": GENERATED_TEST_SUITE_SCHEMA,
                "recipe_identity": recipe.identity,
                "generation_mode": MAJOR_REBUILD_GENERATION_MODE,
                "cases": [
                    {
                        "case_id": "help-example",
                        "category": "example",
                        "specification_refs": [reference],
                        "arguments": ["--help"],
                        "expected_result": "usage",
                    },
                    {
                        "case_id": "empty-boundary",
                        "category": "boundary",
                        "specification_refs": [reference],
                        "arguments": ["empty.bin", "out.bin"],
                        "expected_result": "ok",
                    },
                    {
                        "case_id": "bad-argv-invariant",
                        "category": "invariant",
                        "specification_refs": [reference],
                        "arguments": ["--unknown-flag"],
                        "expected_result": "error",
                    },
                ],
            }
        )
        suite_path = root.joinpath(*Path(GENERATED_TEST_SUITE_PATH).parts)
        suite_path.parent.mkdir(parents=True, exist_ok=True)
        suite_path.write_bytes(suite_content)
        suite = validate_generated_test_suite(
            suite_content,
            recipe_identity=recipe.identity,
            specification_references=recipe.non_acceptance_document_paths,
            acceptance_arguments=_acceptance_argument_vectors(recipe),
            result_shape=_acceptance_result_shape(recipe),
        )
        source_bom_content, source_bom = build_cyclonedx_bom(
            lifecycle=CycloneDxLifecycle.SOURCE,
            managed_graph=recipe.managed_sbom_graph,
        )
        source_bom_path = root.joinpath(*Path(CYCLONEDX_SOURCE_SBOM_PATH).parts)
        source_bom_path.parent.mkdir(parents=True, exist_ok=True)
        source_bom_path.write_bytes(source_bom_content)
        tree = local_generated_source_tree_identity(root)
        request = prepared.request.request
        recipe_identity = ContentIdentity.parse_uri(recipe.identity)
        planned_request_identity = canonical_identity(
            {
                "schema": "literate-ai/native-cli-cpp-fixture-request@1",
                "prompt_identity": request.prompt_identity.uri,
            }
        )
        candidate = GeneratedSourceCandidate(
            prepared.plan.component_revision,
            request.identity,
            planned_request_identity,
            prepared.plan.identity,
            prepared.plan.generation_key.identity,
            request.context_manifest_identity,
            request.prompt_identity,
            recipe_identity,
            prepared.workspace.allocation_identity,
            tree,
            canonical_identity({"bundle": tree.uri}),
            canonical_identity({"manifest": tree.uri}),
            source_bom.bom_identity,
            ContentIdentity.parse_uri(suite.content_identity),
        )
        provenance = SourceGenerationProvenance(
            request.identity,
            planned_request_identity,
            recipe.component_lock_identity,
            self.root_revision,
            prepared.plan.component_revision,
            prepared.plan.identity,
            prepared.plan.generation_key.identity,
            request.context_manifest_identity,
            request.prompt_identity,
            recipe_identity,
            prepared.workspace.allocation_identity,
            canonical_identity({"readiness": prepared.plan.component_revision.uri}),
            (canonical_identity({"route": "native-cli-cpp-fixture"}),),
            (canonical_identity({"model-output": tree.uri}),),
            candidate.identity,
        )
        return SourceGenerationRunOutput(
            candidate, candidate.identity, provenance, provenance.identity
        )


def _execute_real_cpp_lifecycle(
    project_root: Path,
    component_dir: Path,
    lock,
    *,
    cpp_sources: dict[str, str],
    mutate_packaged_binary: bool = False,
):
    project = discover_project(project_root)
    assert project is not None
    snapshot = FilesystemLockedGenerationAuthorityReader().read(
        component_dir,
        target_name="host",
        flavor_selectors=(),
        flavor_roots=tuple(
            project.root / item for item in project.definition.flavor_roots
        ),
    )
    model_identities = {
        node.revision.identity.uri: ContentIdentity(
            HashAlgorithm.SHA256,
            hashlib.sha256(f"model:{node.revision.identity.uri}".encode()).hexdigest(),
        )
        for node in lock.nodes
    }
    execution = plan_component_execution(lock, model_identities=model_identities)
    object_root = project_root / "_build" / "native-cli-e2e"
    if object_root.exists():
        shutil.rmtree(object_root)
    object_root.mkdir(parents=True, exist_ok=True)

    previous_cxx = os.environ.get("CXX")
    if _CPP_COMPILER is not None:
        os.environ["CXX"] = _CPP_COMPILER
    try:
        closure = project_locked_standard_toolchain_closure(snapshot, execution)
        oracle = resolve_component_acceptance_oracle(
            project_root,
            f"litai/components/{root_component_name(lock)}",
            lock,
        )
        generator = _NativeCliCppGenerator(
            snapshot.authority.lock.root_revision, cpp_sources
        )
        runtime = assemble_filesystem_standard_project_runtime(
            generator=generator,
            object_root=object_root / "objects",
            toolchain_closure=closure,
            independent_acceptance_oracle=oracle,
        )
        runtime.lifecycle_ports.retain_evidence_with(
            QualificationEvidenceRecorder(
                max_bytes=16 * 1024 * 1024,
                max_records=4096,
            )
        )
        revisions = tuple(
            plan.component_revision for plan in execution.generation_plans
        )
        invalidation = ComponentInvalidationDecision(
            "native-cli-e2e",
            snapshot.authority.lock.root_revision,
            ComponentChangeSurface.LOCAL_AUTHORITY,
            revisions,
            revisions,
            revisions,
        )
        if mutate_packaged_binary:
            original_package = runtime.lifecycle_ports.create_project_package

            def _tampering_package(*args, **kwargs):
                package_plan, package_result = original_package(*args, **kwargs)
                custody = runtime.lifecycle_ports.project_package_custody(
                    package_plan, package_result
                )
                target_bin = custody.artifact_paths[
                    package_plan.entrypoints[0].source_identity.uri
                ]
                target_bin.write_bytes(target_bin.read_bytes() + b"\x00")
                return package_plan, package_result

            runtime.lifecycle_ports.create_project_package = _tampering_package  # type: ignore[method-assign]

        result = runtime.execute(
            snapshot,
            StandardProjectExecutionRequest(
                PlannedStandardProject(_local_coding_cli_selection(), execution),
                object_root / "workspaces",
                invalidation,
            ),
        )
    finally:
        if previous_cxx is None:
            os.environ.pop("CXX", None)
        else:
            os.environ["CXX"] = previous_cxx

    if not result.lifecycle.successful:
        diagnostics = runtime.lifecycle_ports.failure_diagnostics
        message = (
            json.dumps(diagnostics, sort_keys=True)
            if diagnostics
            else str(
                tuple(
                    (item.failure_code, item.failure_evidence)
                    for item in result.lifecycle.node_results
                )
            )
        )
        raise LocalStandardLifecycleError(
            f"native_cli_e2e.lifecycle_failed: {message}",
        )
    integration = result.lifecycle.root_integration
    assert integration is not None
    evidence_records: dict[str, object] = {}
    for identity, payload in runtime.lifecycle_ports.retained_evidence_records():
        try:
            evidence_records[identity.uri] = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
    return {
        "ports": runtime.lifecycle_ports,
        "evidence": evidence_records,
        "result": result,
        "execution": execution,
        "package_plan": integration.package_plan,
        "package_result": integration.package_result,
        "packaged_execution": integration.packaged_execution_identity,
        "acceptance": integration.independent_acceptance_identity,
    }


class NativeCliValidationAndLoaderTests(unittest.TestCase):
    def test_project_validate_accepts_native_cli_and_refuses_malformed_kinds(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_project(root)
            _write_native_cli_component(project_root, name="hdtest")
            code, payload = _run_cli(
                ["project", "validate", str(project_root), "--json"]
            )
            self.assertEqual(code, 0, payload)
            self.assertTrue(payload["ok"])

            bad_cases = [
                (
                    "cli-application",
                    (
                        "entrypoints:\n"
                        "  - name: ok\n    kind: portable-application\n    path: ok\n"
                        "  - name: bad\n    kind: native-cli\n    path: bad\n"
                    ),
                    "cli-application cannot declare a native-cli entrypoint",
                ),
                (
                    "native-cli-application",
                    (
                        "entrypoints:\n"
                        "  - name: bad\n"
                        "    kind: portable-application\n"
                        "    path: bad\n"
                    ),
                    "native-cli-application requires a native-cli entrypoint",
                ),
                (
                    "native-cli-application",
                    (
                        "entrypoints:\n"
                        "  - name: ok\n    kind: native-cli\n    path: ok\n"
                        "  - name: clash\n"
                        "    kind: portable-application\n"
                        "    path: clash\n"
                    ),
                    "native-cli-application cannot declare a portable-application",
                ),
                (
                    "component",
                    (
                        "entrypoints:\n"
                        "  - name: bad\n"
                        "    kind: native-cli\n"
                        "    path: bad\n"
                    ),
                    "native-cli entrypoints require kind native-cli-application",
                ),
            ]
            for kind, entrypoints_yaml, expected_fragment in bad_cases:
                with self.subTest(kind=kind, expected=expected_fragment):
                    _write_native_cli_component(
                        project_root,
                        name="hdtest",
                        kind=kind,
                        entrypoints_yaml=entrypoints_yaml,
                    )
                    code, err = _run_cli(
                        ["project", "validate", str(project_root), "--json"]
                    )
                    self.assertNotEqual(code, 0)
                    self.assertFalse(err["ok"])
                    self.assertIn(expected_fragment, err["error"]["message"])

    def test_loader_rejects_forbidden_env_and_path_prefix_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / "hdtest.json"
            entrypoint = Entrypoint("hdtest", NATIVE_CLI_ENTRYPOINT_KIND, "hdTest")
            spec_id = canonical_identity("spec-set")
            target_id = canonical_identity("target")

            for forbidden in (
                "PATH",
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "DYLD_INSERT_LIBRARIES",
                "PYTHONPATH",
                "HOME",
                "TMPDIR",
                "TZ",
                "LC_ALL",
                "API_KEY",
            ):
                with self.subTest(env=forbidden):
                    doc = _acceptance_document(
                        component="hdtest",
                        entrypoint="hdtest",
                        specification_set_identity=spec_id.uri,
                        environment={forbidden: "/tmp/evil"},
                    )
                    path.write_text(json.dumps(doc), encoding="utf-8")
                    with self.assertRaises(ComponentAcceptanceError):
                        load_native_cli_acceptance(
                            path,
                            "hdtest",
                            entrypoint,
                            specification_set_identity=spec_id,
                            target_identity=target_id,
                        )

            # Fixture path/prefix collision: "a" and "a/b"
            doc = _acceptance_document(
                component="hdtest",
                entrypoint="hdtest",
                specification_set_identity=spec_id.uri,
            )
            doc["cases"] = [
                {
                    "case_id": "collide-fixtures",
                    "arguments": [],
                    "stdin_base64": None,
                    "expected_exit_code": 0,
                    "stdout": _content(exact=b""),
                    "stderr": _content(exact=b""),
                    "fixtures": [
                        {"path": "a", "mode": 0o600, "content_base64": _b64(b"1")},
                        {"path": "a/b", "mode": 0o600, "content_base64": _b64(b"2")},
                    ],
                    "filesystem": [],
                    "timeout_seconds": 5,
                }
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(
                ComponentAcceptanceError, "path/prefix collision"
            ):
                load_native_cli_acceptance(
                    path,
                    "hdtest",
                    entrypoint,
                    specification_set_identity=spec_id,
                    target_identity=target_id,
                )

            # Filesystem colliding with fixture path
            doc["cases"] = [
                {
                    "case_id": "collide-fs-fixture",
                    "arguments": [],
                    "stdin_base64": None,
                    "expected_exit_code": 0,
                    "stdout": _content(exact=b""),
                    "stderr": _content(exact=b""),
                    "fixtures": [
                        {"path": "in/f", "mode": 0o600, "content_base64": _b64(b"1")},
                    ],
                    "filesystem": [
                        {
                            "path": "in/f",
                            "kind": "file",
                            "mode": 0o640,
                            "maximum_bytes": 10,
                            "content": _content(exact=b"1"),
                        }
                    ],
                    "timeout_seconds": 5,
                }
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(
                ComponentAcceptanceError, "collides with an input fixture"
            ):
                load_native_cli_acceptance(
                    path,
                    "hdtest",
                    entrypoint,
                    specification_set_identity=spec_id,
                    target_identity=target_id,
                )

            # Filesystem file colliding as prefix of another filesystem entry
            doc["cases"] = [
                {
                    "case_id": "collide-fs-file-prefix",
                    "arguments": [],
                    "stdin_base64": None,
                    "expected_exit_code": 0,
                    "stdout": _content(exact=b""),
                    "stderr": _content(exact=b""),
                    "fixtures": [],
                    "filesystem": [
                        {
                            "path": "out",
                            "kind": "file",
                            "mode": 0o640,
                            "maximum_bytes": 10,
                            "content": _content(exact=b"1"),
                        },
                        {
                            "path": "out/child",
                            "kind": "file",
                            "mode": 0o640,
                            "maximum_bytes": 10,
                            "content": _content(exact=b"2"),
                        },
                    ],
                    "timeout_seconds": 5,
                }
            ]
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaisesRegex(
                ComponentAcceptanceError, "path/prefix collision"
            ):
                load_native_cli_acceptance(
                    path,
                    "hdtest",
                    entrypoint,
                    specification_set_identity=spec_id,
                    target_identity=target_id,
                )


@unittest.skipIf(os.name == "nt", "POSIX native C++ CLI e2e fixture")
@unittest.skipUnless(_CPP_COMPILER, "C++ compiler unavailable")
class NativeCliUnmockedLifecycleE2ETests(unittest.TestCase):
    def test_unmocked_cpp_native_cli_validate_lock_build_accept_and_receipt(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_project(root)
            component_dir, lock = _author_and_lock(project_root, name="hdtest")

            # Project verify authority and locks gates pass with native-cli-application.
            code, verify_payload = _run_cli(["verify", str(project_root), "--json"])
            self.assertEqual(code, 0, verify_payload)
            gates = {
                gate["gate"]: gate["state"]
                for gate in verify_payload["result"]["gates"]
            }
            self.assertEqual(gates["authority"], "pass")
            self.assertEqual(gates["locks"], "pass")

            # Author verifier-owned acceptance bound to exact lock spec identity.
            root_node = next(
                item
                for item in lock.nodes
                if item.revision.identity == lock.root_revision
            )
            acceptance_dir = project_root / "litai" / "verification" / "acceptance"
            acceptance_dir.mkdir(parents=True, exist_ok=True)
            acceptance_path = acceptance_dir / "hdtest.json"
            acceptance_path.write_text(
                json.dumps(
                    _acceptance_document(
                        component="hdtest",
                        entrypoint="hdtest",
                        specification_set_identity=(
                            root_node.revision.specification_set_identity.uri
                        ),
                    )
                ),
                encoding="utf-8",
            )

            prior_leak = os.environ.get("LITAI_TEST_AMBIENT_LEAK")
            os.environ["LITAI_TEST_AMBIENT_LEAK"] = "must-not-reach-native-cli"
            try:
                outcome = _execute_real_cpp_lifecycle(
                    project_root,
                    component_dir,
                    lock,
                    cpp_sources={"main.cpp": _native_cli_cpp_source(marker="hdTest")},
                )
            finally:
                if prior_leak is None:
                    os.environ.pop("LITAI_TEST_AMBIENT_LEAK", None)
                else:
                    os.environ["LITAI_TEST_AMBIENT_LEAK"] = prior_leak

            # Packaged execution deferred to independent acceptance.
            evidence = outcome["evidence"]
            deferred_record = evidence[outcome["packaged_execution"].uri]
            self.assertEqual(
                deferred_record["schema"], "literate-ai/packaged-execution-deferred@1"
            )
            self.assertEqual(
                deferred_record["entrypoint_kind"], NATIVE_CLI_ENTRYPOINT_KIND
            )

            # Independent acceptance ran all 3 real native CLI cases.
            acceptance_record = evidence[outcome["acceptance"].uri]
            self.assertEqual(
                acceptance_record["schema"], "literate-ai/local-native-cli-acceptance@2"
            )
            self.assertEqual(len(acceptance_record["observations"]), 3)
            self.assertEqual(
                acceptance_record["target_identity"],
                root_node.target_flavor_selection.identity.uri,
            )
            self.assertEqual(
                acceptance_record["package_target_identity"],
                outcome["package_plan"].target_identity.uri,
            )

            # Substituted packaged binary is refused before acceptance executes.
            with self.assertRaisesRegex(
                LocalStandardLifecycleError, "package custody changed"
            ):
                _execute_real_cpp_lifecycle(
                    project_root,
                    component_dir,
                    lock,
                    cpp_sources={"main.cpp": _native_cli_cpp_source(marker="hdTest")},
                    mutate_packaged_binary=True,
                )

            # Stale specification identity invalidates acceptance and lock authority.
            _write_native_cli_component(
                project_root,
                name="hdtest",
                spec_note="Changed spec invalidates prior acceptance contract.",
            )
            code, relock_payload = _run_cli(
                [
                    "lock",
                    str(component_dir),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, relock_payload)
            project = discover_project(project_root)
            assert project is not None
            new_lock = next(
                item
                for item in current_project_component_locks(project)
                if root_component_name(item) == "hdtest"
            )
            with self.assertRaises(ComponentAcceptanceError):
                resolve_component_acceptance_oracle(
                    project_root, "litai/components/hdtest", new_lock
                )

    def test_unmocked_multi_entrypoint_native_cli_and_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_project(root)
            entrypoints_yaml = (
                "entrypoints:\n"
                "  - name: alpha\n    kind: native-cli\n    path: alpha\n"
                "  - name: beta\n    kind: native-cli\n    path: beta\n"
            )
            _component_dir, lock = _author_and_lock(
                project_root, name="multicli", entrypoints_yaml=entrypoints_yaml
            )
            root_node = next(
                item
                for item in lock.nodes
                if item.revision.identity == lock.root_revision
            )
            acceptance_dir = project_root / "litai" / "verification" / "acceptance"
            acceptance_dir.mkdir(parents=True, exist_ok=True)
            (acceptance_dir / "multicli").mkdir(parents=True, exist_ok=True)
            for ep_name, marker in (("alpha", "ALPHA"), ("beta", "BETA")):
                (acceptance_dir / "multicli" / f"{ep_name}.json").write_text(
                    json.dumps(
                        _acceptance_document(
                            component="multicli",
                            entrypoint=ep_name,
                            specification_set_identity=(
                                root_node.revision.specification_set_identity.uri
                            ),
                            marker=marker,
                        )
                    ),
                    encoding="utf-8",
                )

            outcome = _execute_real_cpp_lifecycle(
                project_root,
                _component_dir,
                lock,
                cpp_sources={
                    "main.cpp": _native_cli_cpp_source(marker="ALPHA"),
                    "beta.cpp": _native_cli_cpp_source(marker="BETA"),
                },
            )
            evidence = outcome["evidence"]
            deferred_record = evidence[outcome["packaged_execution"].uri]
            self.assertEqual(
                deferred_record["schema"],
                "literate-ai/multi-entrypoint-packaged-execution@1",
            )
            self.assertEqual(
                [item["status"] for item in deferred_record["entrypoints"]],
                ["deferred", "deferred"],
            )
            acceptance_record = evidence[outcome["acceptance"].uri]
            self.assertEqual(
                acceptance_record["schema"],
                "literate-ai/multi-entrypoint-independent-acceptance@1",
            )
            self.assertEqual(len(acceptance_record["entrypoints"]), 2)

    def test_unmocked_refuses_undeclared_fs_mutation_timeout_and_overflow(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_project(root)
            _component_dir, lock = _author_and_lock(project_root, name="hdtest")
            root_node = next(
                item
                for item in lock.nodes
                if item.revision.identity == lock.root_revision
            )
            acceptance_dir = project_root / "litai" / "verification" / "acceptance"
            acceptance_dir.mkdir(parents=True, exist_ok=True)
            acceptance_path = acceptance_dir / "hdtest.json"

            # 1. Undeclared filesystem delta fails acceptance.
            acceptance_path.write_text(
                json.dumps(
                    _acceptance_document(
                        component="hdtest",
                        entrypoint="hdtest",
                        specification_set_identity=(
                            root_node.revision.specification_set_identity.uri
                        ),
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                LocalStandardLifecycleError, "complete declared projection"
            ):
                _execute_real_cpp_lifecycle(
                    project_root,
                    _component_dir,
                    lock,
                    cpp_sources={"main.cpp": _native_cli_cpp_source(rogue=True)},
                )

            # 2. Mutating an input fixture fails acceptance.
            acceptance_path.write_text(
                json.dumps(
                    _acceptance_document(
                        component="hdtest",
                        entrypoint="hdtest",
                        specification_set_identity=(
                            root_node.revision.specification_set_identity.uri
                        ),
                        extra_cases=[
                            {
                                "case_id": "mutate-input",
                                "arguments": ["--mutate-fixture"],
                                "stdin_base64": None,
                                "expected_exit_code": 0,
                                "stdout": _content(exact=b""),
                                "stderr": _content(exact=b""),
                                "fixtures": [
                                    {
                                        "path": "input.bin",
                                        "mode": 0o600,
                                        "content_base64": _b64(b"original"),
                                    }
                                ],
                                "filesystem": [],
                                "timeout_seconds": 5,
                            }
                        ],
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                LocalStandardLifecycleError, "changed or removed an input fixture"
            ):
                _execute_real_cpp_lifecycle(
                    project_root,
                    _component_dir,
                    lock,
                    cpp_sources={"main.cpp": _native_cli_cpp_source()},
                )

            # 3. Exceeding stdout byte limit fails acceptance.
            acceptance_path.write_text(
                json.dumps(
                    _acceptance_document(
                        component="hdtest",
                        entrypoint="hdtest",
                        specification_set_identity=(
                            root_node.revision.specification_set_identity.uri
                        ),
                        stdout_limit_bytes=256,
                        extra_cases=[
                            {
                                "case_id": "flood",
                                "arguments": ["--flood-stdout"],
                                "stdin_base64": None,
                                "expected_exit_code": 0,
                                "stdout": _content(contains=("X",)),
                                "stderr": _content(exact=b""),
                                "fixtures": [],
                                "filesystem": [],
                                "timeout_seconds": 5,
                            }
                        ],
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                LocalStandardLifecycleError, "stream exceeded its byte budget"
            ):
                _execute_real_cpp_lifecycle(
                    project_root,
                    _component_dir,
                    lock,
                    cpp_sources={"main.cpp": _native_cli_cpp_source()},
                )

            # 4. Exceeding case timeout fails acceptance with tree kill.
            acceptance_path.write_text(
                json.dumps(
                    _acceptance_document(
                        component="hdtest",
                        entrypoint="hdtest",
                        specification_set_identity=(
                            root_node.revision.specification_set_identity.uri
                        ),
                        extra_cases=[
                            {
                                "case_id": "timeout-case",
                                "arguments": ["--sleep"],
                                "stdin_base64": None,
                                "expected_exit_code": 0,
                                "stdout": _content(exact=b""),
                                "stderr": _content(exact=b""),
                                "fixtures": [],
                                "filesystem": [],
                                "timeout_seconds": 0.2,
                            }
                        ],
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(LocalStandardLifecycleError, "timed out"):
                _execute_real_cpp_lifecycle(
                    project_root,
                    _component_dir,
                    lock,
                    cpp_sources={"main.cpp": _native_cli_cpp_source()},
                )


if __name__ == "__main__":
    unittest.main()

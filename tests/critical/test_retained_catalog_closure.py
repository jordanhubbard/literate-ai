"""Tests for complete retained native tree Component catalogs and selective closure."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters.retained_catalog_closure import (
    RetainedCatalogClosureError,
    execute_retained_catalog_closure,
    plan_retained_catalog_closure,
)
from literate_ai.adapters.retained_project_execution import (
    RetainedProjectExecutionError,
)
from literate_ai.contracts.identity import ComponentCoordinate
from literate_ai.contracts.retained_catalog_closure import (
    RetainedCatalogDependency,
    RetainedCatalogUnit,
    RetainedUnitCondition,
    RetainedUnitDependencyKind,
    RetainedUnitLifecycleState,
    RetainedVariantProfile,
)
from literate_ai.contracts.retained_component_ownership import RetainedComponentOwner
from literate_ai.contracts.retained_project import (
    RetainedProjectLimits,
    RetainedProjectManifest,
    RetainedProjectMember,
)
from tests.support.fixtures_test_component_lock_contracts import component_authoring


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _owner(prefix: str, authoring) -> RetainedComponentOwner:
    return RetainedComponentOwner(prefix, authoring.coordinate, authoring.identity)


class RetainedCatalogClosureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.shared_mk = component_authoring("shared-mk")
        self.bootstrap = component_authoring("bootstrap-gen")
        self.toolchain = component_authoring("clang-sdk")
        self.libcalc = component_authoring("libcalc")
        self.calc = component_authoring("calc")
        self.extra = component_authoring("extra-opt")
        self.unselected = component_authoring("unselected-tool")
        self.arm64_only = component_authoring("arm64-only-tool")
        self.catalog = (
            self.shared_mk,
            self.bootstrap,
            self.toolchain,
            self.libcalc,
            self.calc,
            self.extra,
            self.unselected,
            self.arm64_only,
        )
        self.owners = (
            _owner("tree", self.shared_mk),
            _owner("tree/arm64", self.arm64_only),
            _owner("tree/bootstrap", self.bootstrap),
            _owner("tree/calc", self.calc),
            _owner("tree/extra", self.extra),
            _owner("tree/libcalc", self.libcalc),
            _owner("tree/toolchain", self.toolchain),
            _owner("tree/unselected", self.unselected),
        )
        self.manifest = RetainedProjectManifest(
            roots=("tree",),
            members=(
                RetainedProjectMember(
                    "tree/arm64/arm64.c", 10, 0o644, "a" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/bootstrap/gen.py", 10, 0o644, "b" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/calc/main.c", 10, 0o644, "c" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/extra/extra.c", 10, 0o644, "e" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/libcalc/calc.c", 10, 0o644, "1" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/mk/common.mk", 10, 0o644, "2" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/toolchain/sdk.txt", 10, 0o644, "3" * 64, "source"
                ),
                RetainedProjectMember(
                    "tree/unselected/unused.c", 10, 0o644, "4" * 64, "source"
                ),
            ),
            limits=RetainedProjectLimits(100, 1024, 10240),
            directories=(
                "tree",
                "tree/arm64",
                "tree/bootstrap",
                "tree/calc",
                "tree/extra",
                "tree/libcalc",
                "tree/mk",
                "tree/toolchain",
                "tree/unselected",
            ),
            component_ownership=self.owners,
        )
        self.units = (
            RetainedCatalogUnit(
                component=self.shared_mk.coordinate,
                authoring_identity=self.shared_mk.identity,
                owned_prefixes=("tree",),
            ),
            RetainedCatalogUnit(
                component=self.bootstrap.coordinate,
                authoring_identity=self.bootstrap.identity,
                owned_prefixes=("tree/bootstrap",),
                dependencies=(
                    RetainedCatalogDependency(
                        "shared-rules",
                        self.shared_mk.coordinate,
                        RetainedUnitDependencyKind.SHARED_INFRASTRUCTURE,
                    ),
                ),
            ),
            RetainedCatalogUnit(
                component=self.toolchain.coordinate,
                authoring_identity=self.toolchain.identity,
                owned_prefixes=("tree/toolchain",),
            ),
            RetainedCatalogUnit(
                component=self.libcalc.coordinate,
                authoring_identity=self.libcalc.identity,
                owned_prefixes=("tree/libcalc",),
                dependencies=(
                    RetainedCatalogDependency(
                        "bootstrap-gen",
                        self.bootstrap.coordinate,
                        RetainedUnitDependencyKind.BOOTSTRAP,
                    ),
                    RetainedCatalogDependency(
                        "shared-rules",
                        self.shared_mk.coordinate,
                        RetainedUnitDependencyKind.SHARED_INFRASTRUCTURE,
                    ),
                    RetainedCatalogDependency(
                        "toolchain-sdk",
                        self.toolchain.coordinate,
                        RetainedUnitDependencyKind.TOOLCHAIN,
                    ),
                ),
            ),
            RetainedCatalogUnit(
                component=self.extra.coordinate,
                authoring_identity=self.extra.identity,
                owned_prefixes=("tree/extra",),
            ),
            RetainedCatalogUnit(
                component=self.calc.coordinate,
                authoring_identity=self.calc.identity,
                owned_prefixes=("tree/calc",),
                dependencies=(
                    RetainedCatalogDependency(
                        "extra-when-enabled",
                        self.extra.coordinate,
                        RetainedUnitDependencyKind.NATIVE,
                        condition=RetainedUnitCondition(
                            required_options=(("WITH_EXTRA", "1"),)
                        ),
                    ),
                    RetainedCatalogDependency(
                        "libcalc",
                        self.libcalc.coordinate,
                        RetainedUnitDependencyKind.NATIVE,
                    ),
                    RetainedCatalogDependency(
                        "shared-rules",
                        self.shared_mk.coordinate,
                        RetainedUnitDependencyKind.SHARED_INFRASTRUCTURE,
                    ),
                ),
            ),
            RetainedCatalogUnit(
                component=self.unselected.coordinate,
                authoring_identity=self.unselected.identity,
                owned_prefixes=("tree/unselected",),
            ),
            RetainedCatalogUnit(
                component=self.arm64_only.coordinate,
                authoring_identity=self.arm64_only.identity,
                owned_prefixes=("tree/arm64",),
                supported_when=RetainedUnitCondition(architectures=("arm64",)),
            ),
        )
        self.x86_release = RetainedVariantProfile(
            target="freebsd-host",
            architecture="x86_64",
            flavor_selectors=("+freebsd", "+native"),
            options=(("WITH_EXTRA", "0"),),
            output_variant="release",
        )

    def test_contract_roundtrips_and_variant_separation(self):
        self.assertEqual(
            RetainedVariantProfile.from_dict(self.x86_release.to_dict()),
            self.x86_release,
        )
        for unit in self.units:
            self.assertEqual(RetainedCatalogUnit.from_dict(unit.to_dict()), unit)

        plan_no_extra = plan_retained_catalog_closure(
            self.manifest,
            authorings=self.catalog,
            units=self.units,
            requested_roots=(self.calc.coordinate,),
            variant=self.x86_release,
        )
        selected_uris = [coord.uri for coord in plan_no_extra.selected_order]
        self.assertEqual(
            set(selected_uris),
            {
                self.shared_mk.coordinate.uri,
                self.bootstrap.coordinate.uri,
                self.toolchain.coordinate.uri,
                self.libcalc.coordinate.uri,
                self.calc.coordinate.uri,
            },
        )
        # Topological order: providers before consumers.
        self.assertLess(
            selected_uris.index(self.shared_mk.coordinate.uri),
            selected_uris.index(self.bootstrap.coordinate.uri),
        )
        self.assertLess(
            selected_uris.index(self.bootstrap.coordinate.uri),
            selected_uris.index(self.libcalc.coordinate.uri),
        )
        self.assertLess(
            selected_uris.index(self.libcalc.coordinate.uri),
            selected_uris.index(self.calc.coordinate.uri),
        )
        # Unselected and unsupported remain explicitly visible with truthful state.
        self.assertEqual(
            plan_no_extra.unit_plan(self.extra.coordinate.uri).state,
            RetainedUnitLifecycleState.UNSELECTED,
        )
        self.assertEqual(
            plan_no_extra.unit_plan(self.unselected.coordinate.uri).state,
            RetainedUnitLifecycleState.UNSELECTED,
        )
        self.assertEqual(
            plan_no_extra.unit_plan(self.arm64_only.coordinate.uri).state,
            RetainedUnitLifecycleState.UNSUPPORTED,
        )

        # Enabling WITH_EXTRA=1 pulls in extra without changing Component identity.
        with_extra = replace(self.x86_release, options=(("WITH_EXTRA", "1"),))
        plan_with_extra = plan_retained_catalog_closure(
            self.manifest,
            authorings=self.catalog,
            units=self.units,
            requested_roots=(self.calc.coordinate,),
            variant=with_extra,
        )
        self.assertEqual(
            plan_with_extra.unit_plan(self.extra.coordinate.uri).state,
            RetainedUnitLifecycleState.SELECTED,
        )
        self.assertNotEqual(
            plan_with_extra.unit_plan(
                self.calc.coordinate.uri
            ).effective_input_identity,
            plan_no_extra.unit_plan(self.calc.coordinate.uri).effective_input_identity,
        )

    def test_shared_input_and_variant_invalidation(self):
        baseline = plan_retained_catalog_closure(
            self.manifest,
            authorings=self.catalog,
            units=self.units,
            requested_roots=(self.calc.coordinate,),
            variant=self.x86_release,
        )
        # Editing shared infrastructure invalidates libcalc & calc, not toolchain.
        mutated_shared = replace(
            self.manifest,
            members=tuple(
                replace(m, sha256="9" * 64) if m.path == "tree/mk/common.mk" else m
                for m in self.manifest.members
            ),
        )
        after_shared = plan_retained_catalog_closure(
            mutated_shared,
            authorings=self.catalog,
            units=self.units,
            requested_roots=(self.calc.coordinate,),
            variant=self.x86_release,
        )
        self.assertNotEqual(
            after_shared.unit_plan(self.calc.coordinate.uri).effective_input_identity,
            baseline.unit_plan(self.calc.coordinate.uri).effective_input_identity,
        )
        self.assertNotEqual(
            after_shared.unit_plan(
                self.libcalc.coordinate.uri
            ).effective_input_identity,
            baseline.unit_plan(self.libcalc.coordinate.uri).effective_input_identity,
        )
        self.assertEqual(
            after_shared.unit_plan(
                self.toolchain.coordinate.uri
            ).effective_input_identity,
            baseline.unit_plan(self.toolchain.coordinate.uri).effective_input_identity,
        )

        # Editing an unselected component does NOT invalidate calc's effective identity.
        mutated_unselected = replace(
            self.manifest,
            members=tuple(
                replace(m, sha256="8" * 64)
                if m.path == "tree/unselected/unused.c"
                else m
                for m in self.manifest.members
            ),
        )
        after_unselected = plan_retained_catalog_closure(
            mutated_unselected,
            authorings=self.catalog,
            units=self.units,
            requested_roots=(self.calc.coordinate,),
            variant=self.x86_release,
        )
        self.assertEqual(
            after_unselected.unit_plan(
                self.calc.coordinate.uri
            ).effective_input_identity,
            baseline.unit_plan(self.calc.coordinate.uri).effective_input_identity,
        )

    def test_missing_owner_stale_authoring_missing_dep_cycle_and_unsupported_refuse(
        self,
    ):
        # Missing component_ownership on manifest refuses.
        with self.assertRaises(RetainedCatalogClosureError) as err:
            plan_retained_catalog_closure(
                replace(self.manifest, component_ownership=()),
                authorings=self.catalog,
                units=self.units,
                requested_roots=(self.calc.coordinate,),
                variant=self.x86_release,
            )
        self.assertEqual(err.exception.code, "retained_catalog.ownership_required")

        # Stale canonical Component authoring refuses.
        stale_catalog = tuple(
            replace(c, description="stale") if c is self.libcalc else c
            for c in self.catalog
        )
        with self.assertRaises(RetainedCatalogClosureError) as err:
            plan_retained_catalog_closure(
                self.manifest,
                authorings=stale_catalog,
                units=self.units,
                requested_roots=(self.calc.coordinate,),
                variant=self.x86_release,
            )
        self.assertEqual(err.exception.code, "retained_catalog.owner_missing_or_stale")

        # Missing required dependency refuses.
        missing_dep_units = tuple(
            replace(
                u,
                dependencies=(
                    *u.dependencies,
                    RetainedCatalogDependency(
                        "zzz-missing",
                        ComponentCoordinate("examples", "ghost"),
                        RetainedUnitDependencyKind.NATIVE,
                    ),
                ),
            )
            if u.component == self.calc.coordinate
            else u
            for u in self.units
        )
        with self.assertRaises(RetainedCatalogClosureError) as err:
            plan_retained_catalog_closure(
                self.manifest,
                authorings=self.catalog,
                units=missing_dep_units,
                requested_roots=(self.calc.coordinate,),
                variant=self.x86_release,
            )
        self.assertEqual(err.exception.code, "retained_catalog.dependency_missing")

        # Cyclic dependency refuses.
        cyclic_units = tuple(
            replace(
                u,
                dependencies=(
                    *u.dependencies,
                    RetainedCatalogDependency(
                        "zzz-cycle",
                        self.calc.coordinate,
                        RetainedUnitDependencyKind.NATIVE,
                    ),
                ),
            )
            if u.component == self.libcalc.coordinate
            else u
            for u in self.units
        )
        with self.assertRaises(RetainedCatalogClosureError) as err:
            plan_retained_catalog_closure(
                self.manifest,
                authorings=self.catalog,
                units=cyclic_units,
                requested_roots=(self.calc.coordinate,),
                variant=self.x86_release,
            )
        self.assertEqual(err.exception.code, "retained_catalog.dependency_cycle")

        # Selecting an unsupported unit refuses.
        with self.assertRaises(RetainedCatalogClosureError) as err:
            plan_retained_catalog_closure(
                self.manifest,
                authorings=self.catalog,
                units=self.units,
                requested_roots=(self.arm64_only.coordinate,),
                variant=self.x86_release,
            )
        self.assertEqual(
            err.exception.code, "retained_catalog.selected_unit_unsupported"
        )

    def test_five_thousand_unit_catalog_selective_closure_scale(self):
        count = 5000
        shared = component_authoring("shared-root")
        authorings = [shared]
        directories = ["tree"]
        members = [
            RetainedProjectMember("tree/Makefile", 10, 0o644, "0" * 64, "source")
        ]
        owners = [_owner("tree", shared)]
        units = [
            RetainedCatalogUnit(
                component=shared.coordinate,
                authoring_identity=shared.identity,
                owned_prefixes=("tree",),
            )
        ]
        for idx in range(count - 1):
            name = f"u{idx:04d}"
            auth = component_authoring(name)
            authorings.append(auth)
            prefix = f"tree/{name}"
            directories.append(prefix)
            members.append(
                RetainedProjectMember(f"{prefix}/src.c", 10, 0o644, "1" * 64, "source")
            )
            owners.append(_owner(prefix, auth))
            deps = []
            if idx in (0, 1, 2):
                deps.append(
                    RetainedCatalogDependency(
                        "shared",
                        shared.coordinate,
                        RetainedUnitDependencyKind.SHARED_INFRASTRUCTURE,
                    )
                )
            if idx == 2:
                deps.append(
                    RetainedCatalogDependency(
                        "dep-0",
                        authorings[1].coordinate,
                        RetainedUnitDependencyKind.NATIVE,
                    )
                )
                deps.append(
                    RetainedCatalogDependency(
                        "dep-1",
                        authorings[2].coordinate,
                        RetainedUnitDependencyKind.NATIVE,
                    )
                )
            units.append(
                RetainedCatalogUnit(
                    component=auth.coordinate,
                    authoring_identity=auth.identity,
                    owned_prefixes=(prefix,),
                    dependencies=tuple(sorted(deps, key=lambda d: d.dependency_id)),
                )
            )
        large_manifest = RetainedProjectManifest(
            roots=("tree",),
            members=tuple(sorted(members, key=lambda m: m.path)),
            limits=RetainedProjectLimits(count * 2 + 100, 1024, (count + 10) * 1024),
            directories=tuple(sorted(directories)),
            component_ownership=tuple(sorted(owners, key=lambda o: o.prefix)),
        )
        plan = plan_retained_catalog_closure(
            large_manifest,
            authorings=tuple(authorings),
            units=tuple(units),
            requested_roots=(authorings[3].coordinate,),  # u0002 -> u0000, u0001, root
            variant=self.x86_release,
        )
        self.assertEqual(len(plan.units), count)
        self.assertEqual(len(plan.selected_order), 4)
        unselected_count = sum(
            1
            for item in plan.units
            if item.state == RetainedUnitLifecycleState.UNSELECTED
        )
        self.assertEqual(unselected_count, count - 4)

    def test_real_native_multi_component_build_and_independent_acceptance(self):
        cc = shutil.which("cc")
        if cc is None:
            self.skipTest("native C compiler not installed")
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory).resolve()
            files = {
                "tree/mk/flags.txt": "-O2\n",
                "tree/libcalc/calc.h": "int add_pair(int a, int b);\n",
                "tree/libcalc/calc.c": (
                    '#include "calc.h"\nint add_pair(int a, int b) { return a + b; }\n'
                ),
                "tree/calc/main.c": (
                    "#include <stdio.h>\n"
                    '#include "../libcalc/calc.h"\n'
                    'int main(void) { printf("%d\\n", add_pair(19, 23)); return 0; }\n'
                ),
                "tree/unselected/unused.c": (
                    "#error unselected unit must never be compiled\n"
                ),
                "tree/arm64/arm64.c": "#error arm64 unit must never be compiled\n",
            }
            for rel, content in files.items():
                path = workspace / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            (workspace / "out").mkdir()

            manifest = RetainedProjectManifest(
                roots=("tree",),
                members=tuple(
                    RetainedProjectMember(
                        rel,
                        len(content.encode("utf-8")),
                        0o644,
                        _sha256_text(content),
                        "source",
                    )
                    for rel, content in sorted(files.items())
                ),
                limits=RetainedProjectLimits(100, 4096, 65536),
                directories=(
                    "tree",
                    "tree/arm64",
                    "tree/calc",
                    "tree/libcalc",
                    "tree/mk",
                    "tree/unselected",
                ),
                component_ownership=(
                    _owner("tree", self.shared_mk),
                    _owner("tree/arm64", self.arm64_only),
                    _owner("tree/calc", self.calc),
                    _owner("tree/libcalc", self.libcalc),
                    _owner("tree/unselected", self.unselected),
                ),
            )
            native_units = (
                RetainedCatalogUnit(
                    component=self.shared_mk.coordinate,
                    authoring_identity=self.shared_mk.identity,
                    owned_prefixes=("tree",),
                ),
                RetainedCatalogUnit(
                    component=self.libcalc.coordinate,
                    authoring_identity=self.libcalc.identity,
                    owned_prefixes=("tree/libcalc",),
                    dependencies=(
                        RetainedCatalogDependency(
                            "shared",
                            self.shared_mk.coordinate,
                            RetainedUnitDependencyKind.SHARED_INFRASTRUCTURE,
                        ),
                    ),
                    build_command=(
                        cc,
                        "-c",
                        "tree/libcalc/calc.c",
                        "-o",
                        "out/calc.o",
                    ),
                ),
                RetainedCatalogUnit(
                    component=self.calc.coordinate,
                    authoring_identity=self.calc.identity,
                    owned_prefixes=("tree/calc",),
                    dependencies=(
                        RetainedCatalogDependency(
                            "libcalc",
                            self.libcalc.coordinate,
                            RetainedUnitDependencyKind.NATIVE,
                        ),
                        RetainedCatalogDependency(
                            "shared",
                            self.shared_mk.coordinate,
                            RetainedUnitDependencyKind.SHARED_INFRASTRUCTURE,
                        ),
                    ),
                    build_command=(
                        cc,
                        "tree/calc/main.c",
                        "out/calc.o",
                        "-o",
                        calc_exe := ("out/calc.exe" if os.name == "nt" else "out/calc"),
                    ),
                    acceptance_command=(
                        sys.executable,
                        "-c",
                        (
                            "import subprocess; "
                            f"out = subprocess.check_output("
                            f"['./{calc_exe}'], text=True); "
                            "assert out.strip() == '42', out"
                        ),
                    ),
                ),
                RetainedCatalogUnit(
                    component=self.unselected.coordinate,
                    authoring_identity=self.unselected.identity,
                    owned_prefixes=("tree/unselected",),
                    build_command=(cc, "tree/unselected/unused.c", "-o", "out/unused"),
                ),
                RetainedCatalogUnit(
                    component=self.arm64_only.coordinate,
                    authoring_identity=self.arm64_only.identity,
                    owned_prefixes=("tree/arm64",),
                    supported_when=RetainedUnitCondition(architectures=("arm64",)),
                    build_command=(cc, "tree/arm64/arm64.c", "-o", "out/arm64"),
                ),
            )
            native_catalog = (
                self.shared_mk,
                self.libcalc,
                self.calc,
                self.unselected,
                self.arm64_only,
            )
            plan = plan_retained_catalog_closure(
                manifest,
                authorings=native_catalog,
                units=native_units,
                requested_roots=(self.calc.coordinate,),
                variant=self.x86_release,
            )
            # Without independent acceptance, built units stay honestly BUILT_UNTESTED.
            built_only = execute_retained_catalog_closure(
                plan,
                units=native_units,
                workspace_root=workspace,
                run_acceptance=False,
                declared_artifacts={self.calc.coordinate.uri: (calc_exe,)},
            )
            self.assertEqual(
                built_only.unit_execution(self.calc.coordinate.uri).state,
                RetainedUnitLifecycleState.BUILT_UNTESTED,
            )
            self.assertEqual(
                built_only.unit_execution(self.unselected.coordinate.uri).state,
                RetainedUnitLifecycleState.UNSELECTED,
            )
            self.assertEqual(
                built_only.unit_execution(self.arm64_only.coordinate.uri).state,
                RetainedUnitLifecycleState.UNSUPPORTED,
            )
            self.assertFalse((workspace / "out/unused").exists())
            self.assertFalse((workspace / "out/arm64").exists())

            # With independent acceptance, calc transitions to ACCEPTED.
            accepted = execute_retained_catalog_closure(
                plan,
                units=native_units,
                workspace_root=workspace,
                run_acceptance=True,
                declared_artifacts={self.calc.coordinate.uri: (calc_exe,)},
            )
            calc_exec = accepted.unit_execution(self.calc.coordinate.uri)
            self.assertEqual(calc_exec.state, RetainedUnitLifecycleState.ACCEPTED)
            self.assertEqual(calc_exec.build_exit_code, 0)
            self.assertEqual(calc_exec.acceptance_exit_code, 0)
            self.assertEqual(len(calc_exec.artifact_digests), 1)
            self.assertEqual(
                subprocess.check_output(
                    [str(workspace / calc_exe)], text=True
                ).strip(),
                "42",
            )
            # Existing unqualified retained-project execution guard stays intact.
            self.assertTrue(issubclass(RetainedProjectExecutionError, ValueError))

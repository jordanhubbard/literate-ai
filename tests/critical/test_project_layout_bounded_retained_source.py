"""Owned local source + actual read owners; retained metadata explicitly modeled.

Installed-origin lookup is the established resource-fixture seam. No baseline,
native process, executable, source move, receipt or release success is fabricated.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import unittest
from dataclasses import replace
from unittest.mock import patch

from literate_ai.adapters import harness_inventory as renderer
from literate_ai.adapters import (
    project_layout_framework_observation as source_observation,
)
from literate_ai.adapters import project_layout_framework_resources as resources
from literate_ai.adapters import (
    project_layout_retained_source_observation as production,
)
from literate_ai.adapters import retained_harness_readmission as readmission
from literate_ai.adapters.harness_inventory import HARNESS_INVENTORY_SCHEMA
from literate_ai.adapters.harness_tree import (
    SOURCE_SCOPE_SCHEMA,
    _identity,
    observe_retained_source_bytes,
    observe_retained_tree,
)
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutObservation,
    ProjectLayoutPlanError,
)
from literate_ai.adapters.retained_harness_receipts import (
    retained_harness_receipt_policy,
)
from literate_ai.adapters.retained_layout import RetainedLayoutDeclaration
from literate_ai.contracts import (
    ContentIdentity,
    ProjectInitializationBaselineFile,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.operator_adoption import (
    ConversionAuthorityStage,
    ConversionAuthorityState,
)
from literate_ai.projects import serialize_project_configuration
from tests.critical import test_project_layout_framework_resources as support

_WRAPPER = "components/legacy-project-wrapper"


def _ci(content):
    return ContentIdentity.parse_uri("sha256:" + hashlib.sha256(content).hexdigest())


class BoundedRetainedSourceTests(unittest.TestCase):
    def test_read_port_and_guard_code_are_checked_by_original_source_caller(self):
        _project, owner = self.fixture()
        for function in (
            production.retained_metadata_absence,
            production.retained_metadata_absence_guard,
        ):
            with self.subTest(boundary=function.__name__):
                original = function.__code__
                try:
                    function.__code__ = original.replace(co_name="changed")
                    with self.assertRaisesRegex(ValueError, "read port changed"):
                        production.require_original_bounded_retained_source(owner)
                finally:
                    function.__code__ = original

    def test_new_metadata_methods_reject_same_object_code_mutation(self):
        _project, owner = self.fixture()
        for name in ("__init__", "read_coordinate", "project_context"):
            with self.subTest(method=name):
                function = getattr(production._Metadata, name)
                original_code = function.__code__
                try:
                    function.__code__ = original_code.replace(co_name="changed")
                    with self.assertRaisesRegex(ValueError, "metadata method changed"):
                        production.require_original_bounded_retained_source(owner)
                finally:
                    function.__code__ = original_code

    def test_new_metadata_optional_default_rejects_in_place_mutation(self):
        _project, owner = self.fixture()
        keywords = production._Metadata.read_coordinate.__kwdefaults__
        with patch.dict(keywords, optional=True):
            with self.assertRaisesRegex(ValueError, "metadata method changed"):
                production.require_original_bounded_retained_source(owner)

    def fixture(self):
        project, _observed, origin = support.framework_fixture(self)
        implementation = "components/legacy-project-wrapper/implementation"
        source_root = project.root / implementation
        payload = b"# original never executed\r\n" + str(source_root).encode() + b"\r\n"
        project.write(implementation + "/main.py", payload)
        project.write(
            "litai/components/legacy-project-wrapper/component.md",
            b"# Original legacy wrapper role fixture; no execution admission\n",
        )
        scope = {
            "schema": SOURCE_SCOPE_SCHEMA,
            "policy": "filesystem-pruned@1",
            "paths": ["main.py"],
            "paths_identity": _identity(["main.py"]),
            "excluded_roots": [],
            "excluded": [],
        }
        inventory = {
            "schema": HARNESS_INVENTORY_SCHEMA,
            "findings": [],
            "commands": {},
            "stages": [],
            "ci": {},
            "source_scope": scope,
        }
        project.write(
            "litai/.literate/legacy-lift-shift.json",
            canonical_json_bytes({"implementation_directory": implementation}) + b"\n",
        )
        project.write(
            "litai/.literate/harness-inventory.json",
            canonical_json_bytes(inventory) + b"\n",
        )
        project.refresh()
        project.inventory["retained_implementation"] = implementation
        project.rehash()
        observed = ProjectLayoutObservation(
            project.snapshot,
            project.context,
            project.inventory,
            project.observations,
            project.contents,
            project.bases,
        )
        self.enterContext(
            patch.object(resources, "_read_current_origin", return_value=origin)
        )
        resource_owner = resources.observe_original_framework_resources(observed)
        owner = production.observe_original_bounded_retained_source(
            observed, resource_owner
        )
        self.addCleanup(production.close_original_bounded_retained_source, owner)
        return project, owner

    def placed_fixture(self):
        """Placed, readmitted wrapper variant; the root fixture above is unchanged.

        Only callback-custody tests that need an admitted converted ingress use it.
        """
        project, _observed, origin = support.framework_fixture(self)
        implementation = _WRAPPER + "/implementation"
        source_root = project.root / implementation
        payload = b"# original never executed\r\n" + str(source_root).encode() + b"\r\n"
        project.write(implementation + "/main.py", payload)
        scope = {
            "schema": SOURCE_SCOPE_SCHEMA,
            "policy": "filesystem-pruned@1",
            "paths": ["main.py"],
            "paths_identity": _identity(["main.py"]),
            "excluded_roots": [],
            "excluded": [],
        }
        source = observe_retained_tree(source_root, scope)["source_tree"]
        commands = {
            name: {"command": "make " + name, "evidence": "historical-fixture"}
            for name in ("build", "test", "package")
        }
        inventory = {
            "schema": renderer.HARNESS_INVENTORY_SCHEMA,
            "findings": [],
            "commands": commands,
            "stages": [
                {"id": name, "cwd": ".", **command}
                for name, command in commands.items()
            ],
            "ci": {},
            "source_scope": scope,
        }
        phases = [
            {"phase": name, "exit_code": 0, "timed_out": False, "source_tree": source}
            for name in commands
        ]
        baseline = {
            "schema": renderer.HARNESS_BASELINE_SCHEMA,
            "state": "passed",
            "phase_count": len(phases),
            "phases": phases,
            "source_scope": scope,
            "legacy_source_tree_before": source,
            "legacy_source_tree_after": source,
        }
        parity = {
            "schema": renderer.HARNESS_PARITY_SCHEMA,
            "state": "passed",
            "phase_count": len(phases),
            "phases": [
                {**row, "parity": True, "baseline_source_tree": source}
                for row in phases
            ],
        }
        layout = RetainedLayoutDeclaration(
            "litai/" + _WRAPPER, implementation, (), None
        )
        lift = {
            "schema": "literate-ai/legacy-lift-shift@1",
            "state": "passed",
            "implementation_directory": implementation,
            "wrapper_component": layout.wrapper_component,
            "layout_identity": layout.identity,
            "previous_layout_identity": None,
            "phase_11_parity_identity": _ci(
                json.dumps(parity, sort_keys=True, separators=(",", ":")).encode()
            ).uri,
            "phase_12_parity": copy.deepcopy(parity),
        }
        wrapper_bytes = renderer.render_harness_wrapper(
            inventory, legacy_directory=implementation
        ).encode()
        # The placed layout is admitted only through its genuine renewal binding.
        readmission_binding = {
            "schema": "literate-ai/retained-layout-readmission@1",
            "layout_identity": canonical_identity(layout.to_dict()).uri,
            "implementation_directory": implementation,
            "wrapper_component": layout.wrapper_component,
            "lift_shift_identity": canonical_identity(lift).uri,
            "inventory_identity": canonical_identity(inventory).uri,
            "source_tree_identity": source["identity"],
            "wrapper_identity": "sha256:" + hashlib.sha256(wrapper_bytes).hexdigest(),
        }
        baseline["layout_readmission"] = readmission_binding
        parity["layout_readmission"] = readmission_binding
        # A mixed Component catalog whose wrapper bundle was placed under litai/:
        # the paired initialization baseline records exactly the placed wrapper
        # Component and harness wrapper, so the wrapper resolves to litai/ while
        # the retained implementation stays at its native root coordinate.
        project.definition = replace(
            project.definition,
            component_roots=("components", "litai/components"),
            test_receipt_policy=retained_harness_receipt_policy(inventory),
        )
        project.write(
            project.manifest, serialize_project_configuration(project.definition)
        )
        entries = {
            name: content.encode()
            for name, content in renderer.legacy_shim_authority(
                inventory, baseline
            ).items()
        }
        entries["litai.harness.mk"] = wrapper_bytes
        placed = {}
        for name, content in entries.items():
            if name == "litai.harness.mk" or name.startswith(_WRAPPER + "/"):
                name = "litai/" + name
            placed[name] = content
            project.write(name, content)
        files = {row.path: row for row in project.baseline.files}
        files.update(
            {
                name: ProjectInitializationBaselineFile(
                    name, len(content), _ci(content)
                )
                for name, content in placed.items()
            }
        )
        project.baseline = replace(
            project.baseline,
            files=tuple(sorted(files.values(), key=lambda row: row.path)),
        )
        project.write(
            "litai/.literate/initialization-baseline.json",
            canonical_json_bytes(project.baseline.to_dict()) + b"\n",
        )
        conversion = ConversionAuthorityState(
            project.definition.project_id,
            ConversionAuthorityStage.WRAPPED,
            (ContentIdentity.parse_uri("sha256:" + "d" * 64),),
        )
        records = {
            "harness-inventory.json": inventory,
            "legacy-harness-baseline.json": baseline,
            "legacy-wrapper-parity.json": parity,
            "legacy-lift-shift.json": lift,
            "conversion-authority.json": conversion.to_dict(),
            "retained-layout.json": layout.to_dict(),
        }
        for name, value in records.items():
            project.write(
                "litai/.literate/" + name, canonical_json_bytes(value) + b"\n"
            )
        project.refresh()
        project.inventory["retained_implementation"] = implementation
        project.rehash()
        observed = ProjectLayoutObservation(
            project.snapshot,
            project.context,
            project.inventory,
            project.observations,
            project.contents,
            project.bases,
        )
        self.enterContext(
            patch.object(resources, "_read_current_origin", return_value=origin)
        )
        resource_owner = resources.observe_original_framework_resources(observed)
        owner = production.observe_original_bounded_retained_source(
            observed, resource_owner
        )
        self.addCleanup(production.close_original_bounded_retained_source, owner)
        return project, owner

    def test_actual_raw_and_normalized_source_protocol_match_original_observer(self):
        _project, owner = self.fixture()
        raw = observe_retained_source_bytes(owner.root, owner.scope)
        source_tree = observe_retained_tree(owner.root, owner.scope)["source_tree"]
        self.assertEqual(owner.raw, raw)
        self.assertEqual(
            production.bounded_retained_source_tree_for(
                owner, owner.root, owner.inventory
            ),
            source_tree,
        )
        with (
            patch.object(
                readmission,
                "capture_retained_source_scope",
                side_effect=AssertionError("legacy fallback"),
            ),
            patch.object(
                readmission,
                "observe_retained_source_bytes",
                side_effect=AssertionError("legacy source read"),
            ),
            patch.object(
                readmission,
                "observe_retained_tree",
                side_effect=AssertionError("legacy tree read"),
            ),
            patch.object(
                readmission,
                "_source_native_inputs",
                side_effect=AssertionError("legacy native inputs"),
            ),
            readmission._readmission_source_inputs(
                owner.root,
                owner.inventory,
                expected_tree=source_tree,
                _bounded_source=owner,
            ) as inputs,
        ):
            self.assertIs(inputs.scope, owner.scope)
            self.assertIs(inputs.raw, owner.raw)
            inputs.require_for(owner.root, owner.inventory)

    def test_absent_option_keeps_original_source_path(self):
        _project, owner = self.fixture()
        with patch.object(
            readmission, "capture_retained_source_scope", return_value=owner.scope
        ) as legacy:
            with readmission._readmission_source_inputs(
                owner.root, owner.inventory
            ) as inputs:
                self.assertIsNone(readmission._bounded_readmission(inputs))
                self.assertEqual(inputs.raw, owner.raw)
        self.assertGreater(legacy.call_count, 0)

    def test_changed_source_refuses_with_original_readmission_error_and_cause(self):
        _project, owner = self.fixture()
        with self.assertRaises(readmission.RetainedHarnessReadmissionError):
            with readmission._readmission_source_inputs(
                owner.root, owner.inventory, _bounded_source=owner
            ) as inputs:
                original = (owner.root / "main.py").read_bytes()
                (owner.root / "main.py").write_bytes(original + b"changed\n")
                with self.assertRaises(
                    readmission.RetainedHarnessReadmissionError
                ) as refused:
                    inputs.require_current()
                self.assertIsInstance(
                    refused.exception.__cause__, ProjectLayoutPlanError
                )
                # Restore exact bytes does not adopt a new inode/stamp baseline.
                (owner.root / "main.py").write_bytes(original)
                with self.assertRaises(ProjectLayoutPlanError):
                    production.require_current_bounded_retained_source(owner)

    def test_exact_original_inventory_and_root_pointers_required(self):
        _project, owner = self.fixture()
        with self.assertRaises(readmission.RetainedHarnessReadmissionError):
            with readmission._readmission_source_inputs(
                owner.root, copy.deepcopy(owner.inventory), _bounded_source=owner
            ):
                self.fail("foreign inventory adopted")

    def test_closed_parent_source_owner_cannot_be_reopened_from_saved_data(self):
        _project, owner = self.fixture()
        production.close_original_bounded_retained_source(owner)
        with self.assertRaises(readmission.RetainedHarnessReadmissionError):
            with readmission._readmission_source_inputs(
                owner.root, owner.inventory, _bounded_source=owner
            ):
                self.fail("closed owner reopened")
        with self.assertRaises(ProjectLayoutPlanError):
            production.require_original_bounded_retained_source(copy.copy(owner))

    def test_copied_or_forged_scope_and_changed_callback_never_dispatch(self):
        _project, owner = self.fixture()
        forged = object.__new__(type(owner))
        for name in production._FIELDS:
            object.__setattr__(forged, name, object.__getattribute__(owner, name))
        for foreign in (copy.copy(owner), forged):
            with self.assertRaises(ProjectLayoutPlanError) as refusal:
                production.require_current_bounded_retained_source(foreign)
            self.assertIn("factory", str(refusal.exception))
        calls = []
        object.__setattr__(owner, "_guard", lambda: calls.append(True))
        with self.assertRaises(ProjectLayoutPlanError):
            production.require_current_bounded_retained_source(owner)
        self.assertEqual(calls, [])

    def test_original_process_identity_cannot_be_recreated_from_saved_scope(self):
        _project, owner = self.fixture()
        original_pid = os.getpid()
        with patch.object(production.os, "getpid", return_value=original_pid + 1):
            with self.assertRaises(ProjectLayoutPlanError):
                production.require_original_bounded_retained_source(owner)

    def test_borrowed_lifetime_cannot_be_reset_and_copies_are_not_admitted(self):
        _project, owner = self.fixture()
        with readmission._readmission_source_inputs(
            owner.root, owner.inventory, _bounded_source=owner
        ) as inputs:
            copied = copy.copy(inputs)
            with self.assertRaises(readmission.RetainedHarnessReadmissionError):
                readmission._current_readmission(copied)
        inputs.closed = False
        with self.assertRaises(readmission.RetainedHarnessReadmissionError):
            readmission._current_readmission(inputs)

    def test_foreign_class_descriptor_before_first_borrow_never_runs(self):
        _project, owner = self.fixture()
        calls = []

        class Foreign:
            def __get__(self, *_args):
                calls.append(True)
                return lambda: None

        with patch.object(
            readmission._ReadmissionSourceInputs, "require_current", Foreign()
        ):
            with self.assertRaises(readmission.RetainedHarnessReadmissionError):
                with readmission._readmission_source_inputs(
                    owner.root, owner.inventory, _bounded_source=owner
                ):
                    self.fail("foreign getter adopted")
        self.assertEqual(calls, [])

    def test_foreign_class_descriptor_during_body_never_runs_on_close(self):
        _project, owner = self.fixture()
        calls = []

        class Foreign:
            def __get__(self, *_args):
                calls.append(True)
                return lambda: None

        with self.assertRaises(readmission.RetainedHarnessReadmissionError):
            with readmission._readmission_source_inputs(
                owner.root, owner.inventory, _bounded_source=owner
            ):
                patcher = patch.object(
                    readmission._ReadmissionSourceInputs, "require_current", Foreign()
                )
                patcher.start()
                self.addCleanup(patcher.stop)
        self.assertEqual(calls, [])

    def test_primary_baseexception_survives_closing_source_refusal(self):
        _project, owner = self.fixture()

        class OriginalFailure(BaseException):
            @property
            def __notes__(self):
                raise KeyboardInterrupt("hostile annotation")

        original = OriginalFailure("original lifecycle failure")
        with self.assertRaises(OriginalFailure) as caught:
            with readmission._readmission_source_inputs(
                owner.root, owner.inventory, _bounded_source=owner
            ):
                (owner.root / "main.py").write_bytes(b"changed\n")
                raise original
        self.assertIs(caught.exception, original)

    def test_changed_original_scope_record_is_not_readopted(self):
        project, owner = self.fixture()
        path = "litai/.literate/harness-inventory.json"
        project.write(path, project.contents[path] + b" ")
        with self.assertRaises(ProjectLayoutPlanError):
            production.require_current_bounded_retained_source(owner)

    def test_source_root_replacement_and_new_undeclared_file_are_terminal(self):
        for mutation in ("replace", "extra"):
            with self.subTest(mutation=mutation):
                _project, owner = self.fixture()
                if mutation == "replace":
                    owner.root.rename(owner.root.with_name("original-retained"))
                    owner.root.mkdir()
                    (owner.root / "main.py").write_bytes(b"replacement\n")
                else:
                    (owner.root / "undeclared.py").write_bytes(b"not adopted\n")
                with self.assertRaises(ProjectLayoutPlanError):
                    production.require_current_bounded_retained_source(owner)

    def test_even_declared_private_source_stays_unopened_before_native_probe(self):
        _project, owner = self.fixture()
        (owner.root / ".env.local").write_bytes(b"public dummy fixture; never a key\n")
        native = owner.root.lstat()
        original = source_observation._named

        def named(cursor, name):
            if name == ".env.local":
                raise AssertionError("private fixture native probe")
            return original(cursor, name)

        with patch.object(source_observation, "_named", named):
            _nodes, contents, held = source_observation._capture_bound_source_scope(
                owner.root,
                (native.st_dev, native.st_ino, native.st_mode),
                required_paths=(".env.local", "main.py"),
            )
        self.assertNotIn(".env.local", contents)
        self.assertTrue(
            any(row["path"] == ".env.local" and row["source"] for row in held)
        )

    def test_last_original_resource_callback_cannot_change_source_or_producer(self):
        for subject in ("source", "producer"):
            with self.subTest(subject=subject):
                project, owner = self.fixture()
                calls = []

                def origin(calls=calls, subject=subject, owner=owner, project=project):
                    calls.append(True)
                    if len(calls) == 2:
                        if subject == "source":
                            (owner.root / "main.py").write_bytes(b"late mutation\n")
                        else:
                            path = "litai/.literate/harness-inventory.json"
                            project.write(path, project.contents[path] + b" ")
                    return owner.resources.origin

                with patch.object(resources, "_read_current_origin", origin):
                    with self.assertRaises(ProjectLayoutPlanError):
                        production.require_current_bounded_retained_source(owner)
                self.assertEqual(len(calls), 2)

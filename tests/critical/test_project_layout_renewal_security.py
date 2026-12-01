"""Constraint 4 for renewal publication (PROJECT-LAYOUT-001 S6).

The REAL renewal security helpers both renewal owners invoke, on private
POSIX fixtures under TMPDIR: the rewrite policy (the predecessor's owner,
group and ACL at the normal producer's ordinary replacement mode 0o600,
applied through the creating descriptor, or a typed refusal), its decoder
binding, and the held-parent staging directories with their substitution
counters. CURRENT source; NOT the published 1.3.1
fixtures and NOT native-platform qualification. The published security of
REAL renewals is asserted in ``test_update_layout_renewal_step``.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_framework_renewal as framework
from literate_ai.adapters import project_layout_renewal_security as security
from literate_ai.adapters import project_layout_renewal_step as step_module
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_CODE = "project.layout.framework_producer_renewal_conflict"


def _acl_supported(directory: Path) -> bool:
    if shutil.which("setfacl") is None:
        return False
    probe = directory / "acl-probe"
    probe.write_bytes(b"")
    try:
        return (
            subprocess.run(
                ["setfacl", "-m", f"u:{os.getuid()}:r", str(probe)],
                capture_output=True,
            ).returncode
            == 0
        )
    finally:
        probe.unlink()


def _supplementary_gid():
    for gid in os.getgroups():
        if gid != os.getegid():
            return gid
    return None


@unittest.skipUnless(os.name == "posix", "POSIX owner/group/ACL policy")
class RewriteSecurityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.parent = self.base / "literate"
        self.parent.mkdir()

    def staging(self):
        # The renewal owners' interface (core-15 held stage): the stage stays
        # HELD until the test's cleanup, so later staged writes in it are
        # created relative to the held descriptors.
        stack = ExitStack()
        self.addCleanup(stack.close)
        path, parent, held = stack.enter_context(
            security.hold_owned_staging(
                self.parent, ".renewal-test-", ("before", "after"), framework._fail
            )
        )
        return path, parent, held

    def predecessor(self, *, mode=0o640, acl=False, gid=None):
        path = self.base / "component.lock.json"
        path.write_bytes(b"placed\n")
        path.chmod(mode)
        if gid is not None:
            os.chown(path, -1, gid)
        if acl:
            # ``True``: a named-user entry whose mask grants the group class
            # r-- (conflicts with 0o600); a string: that exact ACL spec.
            spec = f"u:{os.getuid()}:r" if acl is True else acl
            subprocess.run(["setfacl", "-m", spec, str(path)], check=True)
        return native_security_identity(path)

    def test_after_image_keeps_predecessor_owner_group_acl_at_0600(self):
        acl = _acl_supported(self.base)
        gid = _supplementary_gid()
        # A real named-user ACL compatible with 0o600 (mask ---).
        before = self.predecessor(acl=acl and f"u:{os.getuid()}:rw-,m::---", gid=gid)
        if acl:
            self.assertIsNotNone(before["acl"]["system.posix_acl_access"])
        staging, _parent, _held = self.staging()
        staged = staging / "after" / "00000"
        node, witness = security.stage_after_image(
            staged, b"renewed\n", before, framework._fail
        )
        live = native_security_identity(staged)
        wanted = security.rewrite_policy(before, 0o600)
        # The published security IS the policy: the predecessor's owner,
        # group and ACL at the ordinary replacement mode; the witness is the
        # creating node's.
        self.assertEqual(witness, wanted)
        self.assertEqual(live, wanted)
        self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
        self.assertEqual((live["uid"], live["gid"]), (before["uid"], before["gid"]))
        self.assertEqual(live["acl"], before["acl"])
        self.assertEqual(node[:2], [staged.stat().st_dev, staged.stat().st_ino])
        if gid is not None:
            self.assertNotEqual(live["gid"], os.getegid())

    def test_acl_conflicting_with_0600_refuses_typed_preserving_inputs(self):
        # A named-user ACL whose mask grants the group class r-- cannot exist
        # at mode 0o600 (setting it rewrites the group bits): the normal
        # producer's mode contract is kept and the after-image is REFUSED.
        if not _acl_supported(self.base):
            self.skipTest("POSIX ACLs are unsupported on this filesystem")
        before = self.predecessor(acl=True)
        self.assertIsNotNone(before["acl"]["system.posix_acl_access"])
        placed = self.base / "component.lock.json"
        placed_node = placed.stat().st_ino
        staging, _parent, _held = self.staging()
        staged = staging / "after" / "00000"
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.stage_after_image(staged, b"renewed\n", before, framework._fail)
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn("refused before publication", str(raised.exception))
        # Inputs preserved: the placed predecessor is untouched; the refused
        # after-image stays only in unpublished private staging.
        self.assertEqual(placed.read_bytes(), b"placed\n")
        self.assertEqual(placed.stat().st_ino, placed_node)
        self.assertEqual(native_security_identity(placed), before)
        self.assertEqual(sorted(os.listdir(self.parent)), [staging.name])

    def test_unreproducible_predecessor_security_refuses_before_publication(self):
        before = self.predecessor()
        foreign = dict(before, gid=0 if os.getegid() != 0 else 1)
        if foreign["gid"] in os.getgroups() or os.geteuid() == 0:
            self.skipTest("the fixture needs a group this process cannot take")
        staging, _parent, _held = self.staging()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.stage_after_image(
                staging / "after" / "00000",
                b"renewed\n",
                foreign,
                framework._fail,
            )
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn("refused before publication", str(raised.exception))

    def test_decoder_binds_after_security_to_the_rewrite_policy(self):
        before = self.predecessor()
        row = {
            "before_mode": 0o640,
            "after_mode": 0o600,
            "before_security": before,
            "after_security": security.rewrite_policy(before, 0o600),
        }
        security.require_rewrite_policy(row, framework._fail)
        for changed in (
            {"after_security": dict(row["after_security"], gid=before["gid"] + 1)},
            {"after_security": dict(row["after_security"], mode=0o640)},
            {
                "after_security": dict(
                    row["after_security"],
                    acl={name: "00" for name in before["acl"]},
                )
            },
            # Preserving the predecessor's mode is NOT the producer action.
            {"after_mode": 0o640, "after_security": dict(before, mode=0o640)},
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                security.require_rewrite_policy({**row, **changed}, framework._fail)
            self.assertEqual(raised.exception.code, _CODE)

    def test_staging_directories_are_private_and_witnessed_from_held_descriptors(
        self,
    ):
        if _acl_supported(self.base):
            # An inherited default ACL is removed through the held descriptor.
            subprocess.run(
                ["setfacl", "-d", "-m", f"u:{os.getuid()}:rwx", str(self.parent)],
                check=True,
            )
        path, parent, held = self.staging()
        self.assertEqual(path.parent, self.parent)
        self.assertEqual(
            parent[:2], [self.parent.stat().st_dev, self.parent.stat().st_ino]
        )
        self.assertEqual(sorted(os.listdir(path)), ["after", "before"])
        for name, member in (
            (".", path),
            *((n, path / n) for n in ("before", "after")),
        ):
            node, witness = held[name]
            live = member.lstat()
            self.assertEqual(node, [live.st_dev, live.st_ino, live.st_mode])
            self.assertEqual(witness, native_security_identity(member))
            self.assertEqual(witness["mode"], 0o700)
            self.assertTrue(all(value is None for value in witness["acl"].values()))

    def _swap(self, replace):
        real = os.mkdir
        seen = {}

        def mkdir(name, mode=0o777, *, dir_fd=None):
            real(name, mode, dir_fd=dir_fd)
            if "original" not in seen:
                seen["original"] = os.stat(name, dir_fd=dir_fd).st_ino
                replace(name, mode, dir_fd, real)
                seen["foreign"] = os.stat(name, dir_fd=dir_fd).st_ino

        with patch.object(os, "mkdir", mkdir):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.staging()
        # Core's shared-parent creating witness refuses; renewal surfaces it
        # as its own typed code with core's code in the message.
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn(
            "project.layout.directory_creation_unproved", str(raised.exception)
        )
        self.assertNotEqual(seen["original"], seen["foreign"])
        return seen

    def test_same_parent_same_mode_directory_swap_refuses_preserving_both(self):
        # Codex's counter shape: after the REAL mkdir returns and before the
        # helper opens the name, the created directory is renamed aside in
        # the same parent and a SAME-MODE directory is made at its name.
        def replace(name, mode, dir_fd, real):
            os.rename(name, "original", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            real(name, mode, dir_fd=dir_fd)

        seen = self._swap(replace)
        names = {
            entry.name: entry.inode()
            for entry in os.scandir(self.parent)
            if not entry.name.startswith("acl-")
        }
        self.assertEqual(names.pop("original"), seen["original"])
        (foreign,) = names.values()
        self.assertEqual(foreign, seen["foreign"])

    @unittest.skipUnless(
        __import__("sys").platform.startswith("linux"), "Linux creating witness"
    )
    def test_stage_child_swap_refuses_through_core_creating_witness(self):
        # Held stage (core-15): stage AREAS are created relative to the held
        # stage descriptor by core's creating witness. The area is renamed
        # aside in the held stage and a same-mode directory made at its name:
        # the kernel namespace record refuses typed (renewal's code, core's
        # code in the message), both nodes preserved.
        real = os.mkdir
        seen = {}

        def mkdir(name, mode=0o777, *, dir_fd=None):
            real(name, mode, dir_fd=dir_fd)
            if name == "before" and "original" not in seen:
                seen["original"] = os.stat(name, dir_fd=dir_fd).st_ino
                os.rename(name, "aside", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                real(name, mode, dir_fd=dir_fd)
                seen["foreign"] = os.stat(name, dir_fd=dir_fd).st_ino

        with patch.object(os, "mkdir", mkdir):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.staging()
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn(
            "project.layout.directory_creation_unproved", str(raised.exception)
        )
        (stage,) = [p for p in self.parent.iterdir() if p.name.startswith(".renewal")]
        names = {entry.name: entry.inode() for entry in os.scandir(stage)}
        self.assertEqual(names, {"aside": seen["original"], "before": seen["foreign"]})

    def test_stage_children_refuse_typed_without_a_kernel_creation_proof(self):
        # Darwin/other POSIX (modelled on this host): core's shared-parent
        # witness refuses BEFORE the top-stage mkdirat, so no stage or area
        # is created and no custody is claimed.
        from literate_ai.adapters import project_layout_filesystem as filesystem

        # The helper predicate itself is pinned in the renewal closure
        # (patching it refuses the closure), so the PLATFORM is modelled.
        with patch.object(filesystem.sys, "platform", "darwin"):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.staging()
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn(
            "project.layout.directory_creation_unproved", str(raised.exception)
        )
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_substituted_core_creating_witness_refuses_the_renewal_closure(self):
        # The core helper and its predicates are pinned in the renewal
        # closure: a substitute refuses before any staging is created.
        from literate_ai.adapters import project_layout_filesystem as filesystem

        for name in (
            "create_witnessed_directory",
            "_kernel_creation_events_supported",
            "hold_witnessed_staging",
            "_create_stage_held",
            "_create_witnessed_child",
            "_write_held",
            "_held_parent",
            "_HELD_STAGE",
        ):
            with self.subTest(name=name):
                with patch.object(filesystem, name, lambda *a, **k: None):
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        self.staging()
                self.assertEqual(raised.exception.code, _CODE)
                self.assertEqual(list(self.parent.iterdir()), [])

    def test_prepopulated_replacement_from_outside_refuses_preserving_both(self):
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()

        def replace(name, mode, dir_fd, real):
            os.rename(name, elsewhere / "original", src_dir_fd=dir_fd)
            real(name, mode, dir_fd=dir_fd)
            planted = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
            try:
                real("planted", 0o700, dir_fd=planted)
            finally:
                os.close(planted)

        seen = self._swap(replace)
        self.assertEqual((elsewhere / "original").stat().st_ino, seen["original"])
        (foreign,) = [entry for entry in os.scandir(self.parent)]
        self.assertEqual(foreign.inode(), seen["foreign"])
        self.assertTrue((Path(foreign.path) / "planted").is_dir())

    def test_group_accessible_replacement_refuses_before_any_chmod(self):
        def replace(name, _mode, dir_fd, real):
            os.rename(name, "original", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            real(name, 0o750, dir_fd=dir_fd)
            os.chmod(name, 0o750, dir_fd=dir_fd)

        seen = self._swap(replace)
        (foreign,) = [
            entry for entry in os.scandir(self.parent) if entry.name != "original"
        ]
        self.assertEqual(foreign.inode(), seen["foreign"])
        # No chmod happened before custody was proved.
        self.assertEqual(stat.S_IMODE(foreign.stat().st_mode), 0o750)

    def test_substituted_security_helpers_are_refused_and_change_the_producer(self):
        before = step_module.producer_identity()

        def other(path, content, before_security, fail):
            return security.secured_filesystem.write_secured_copy(path, content, 0o644)

        with patch.object(security, "stage_after_image", other):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                framework._bindings()
            self.assertEqual(raised.exception.code, _CODE)
            self.assertNotEqual(step_module.producer_identity(), before)
        with patch.object(framework, "_AFTER_IMAGE", other):
            with self.assertRaises(ProjectLayoutPlanError):
                framework._bindings()
        self.assertEqual(step_module.producer_identity(), before)
        framework._bindings()

    def test_changed_policy_values_and_private_helpers_change_identity_or_refuse(
        self,
    ):
        # Mirrors Codex's producer-mode identity counter: patching ONLY a
        # policy global (bytecode unchanged) or a private helper must change
        # the producer identity AND be refused by both owners and the helper.
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        before = step_module.producer_identity()
        staged = self.predecessor(mode=0o600)
        for name, value in (
            ("ORDINARY_REPLACEMENT_MODE", 0o640),
            ("STAGING_MODE", 0o755),
            ("_FLAGS", security._FLAGS & ~os.O_NOFOLLOW),
            ("hold_owned_staging", lambda *args: None),
        ):
            with self.subTest(name=name), patch.object(security, name, value):
                self.assertNotEqual(step_module.producer_identity(), before)
                for owner in (framework, catalog):
                    with self.assertRaises(ProjectLayoutPlanError):
                        owner._bindings()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    security.stage_after_image(
                        self.base / ("after-" + name),
                        b"renewed\n",
                        staged,
                        framework._fail,
                    )
                self.assertIn("closure changed", str(raised.exception))
                self.assertFalse((self.base / ("after-" + name)).exists())
        # A delegate's private helper or its pinned value, likewise.
        for module, name, value in (
            (security.secured_filesystem, "_windows", lambda: False),
            (security.secured_filesystem, "_write_held", lambda *a: None),
            (
                security.secured_filesystem,
                "_create_witnessed_staging_windows",
                lambda *a, **k: None,
            ),
            (security.held_controls, "_kernel", lambda: None),
            (security.native_security, "_POSIX_ACL_ATTRIBUTES", ()),
        ):
            with self.subTest(name=name), patch.object(module, name, value):
                self.assertNotEqual(step_module.producer_identity(), before)
                with self.assertRaises(ProjectLayoutPlanError):
                    framework._bindings()
        self.assertEqual(step_module.producer_identity(), before)
        framework._bindings()
        catalog._bindings()


def _guarded(divisor):
    try:
        return 1 // divisor
    except ZeroDivisionError:
        return "handled"


class CodeFingerprintTests(unittest.TestCase):
    """The semantic code fingerprint covers every execution-relevant field."""

    def test_exception_table_alone_changes_the_fingerprint(self):
        # Codex exception-table counter: the SAME co_code without its
        # exception table runs differently and must not fingerprint equal.
        code = _guarded.__code__
        self.assertTrue(code.co_exceptiontable)
        stripped = code.replace(co_exceptiontable=b"")
        self.assertEqual(stripped.co_code, code.co_code)
        changed = types.FunctionType(stripped, globals())
        self.assertEqual(_guarded(0), "handled")
        with self.assertRaises(ZeroDivisionError):
            changed(0)
        self.assertNotEqual(
            security.code_fingerprint(stripped), security.code_fingerprint(code)
        )

    def test_each_semantic_field_changes_the_fingerprint_with_same_co_code(self):
        code = _guarded.__code__
        constant = next(v for v in code.co_consts if v == "handled")
        for field, value in (
            ("co_exceptiontable", b""),
            (
                "co_consts",
                tuple("other" if v is constant else v for v in code.co_consts),
            ),
            ("co_names", tuple("ValueError" for _ in code.co_names)),
            ("co_varnames", tuple(n + "_" for n in code.co_varnames)),
            ("co_flags", code.co_flags | 0x20),
            ("co_stacksize", code.co_stacksize + 1),
            ("co_argcount", 0),
            ("co_kwonlyargcount", {"co_argcount": 0, "co_kwonlyargcount": 1}),
            ("co_posonlyargcount", 1),
        ):
            with self.subTest(field=field):
                changes = value if type(value) is dict else {field: value}
                changed = code.replace(**changes)
                self.assertEqual(changed.co_code, code.co_code)
                self.assertNotEqual(
                    security.code_fingerprint(changed),
                    security.code_fingerprint(code),
                )
        # Nested code constants are fingerprinted recursively.
        outer = compile("def f():\n    return 'inner'\n", "<probe>", "exec")
        nested = next(c for c in outer.co_consts if isinstance(c, types.CodeType))
        replaced = outer.replace(
            co_consts=tuple(
                nested.replace(
                    co_consts=tuple(
                        "x" if v == "inner" else v for v in nested.co_consts
                    )
                )
                if c is nested
                else c
                for c in outer.co_consts
            )
        )
        self.assertEqual(replaced.co_code, outer.co_code)
        self.assertNotEqual(
            security.code_fingerprint(replaced), security.code_fingerprint(outer)
        )

    def test_diagnostic_fields_and_warm_up_do_not_change_the_fingerprint(self):
        code = _guarded.__code__
        moved = code.replace(co_filename="elsewhere.py", co_firstlineno=1)
        self.assertEqual(
            security.code_fingerprint(moved), security.code_fingerprint(code)
        )
        # Specialization rewrites only ``_co_code_adaptive``; identity is stable.
        before = step_module.producer_identity()
        for index in range(4000):
            security.rewrite_policy({"kind": "posix", "mode": index}, 0o600)
            _guarded(index % 2)
        self.assertEqual(step_module.producer_identity(), before)

    def test_function_fingerprint_covers_defaults_kwdefaults_and_cells(self):
        def make(value):
            def inner(a, b=1, *, c=2):
                return a + b + c + value

            return inner

        base = make(3)
        reference = security.function_fingerprint(base)
        self.assertEqual(security.function_fingerprint(make(3)), reference)
        self.assertNotEqual(security.function_fingerprint(make(4)), reference)
        other = make(3)
        other.__defaults__ = (5,)
        self.assertNotEqual(security.function_fingerprint(other), reference)
        other = make(3)
        other.__kwdefaults__ = {"c": 5}
        self.assertNotEqual(security.function_fingerprint(other), reference)


class _Box:
    def __init__(self, value):
        self.value = value


class _Slotted:
    __slots__ = ("value",)

    def __init__(self, value):
        self.value = value


class ValueStateFingerprintTests(unittest.TestCase):
    """Codex helper counters (d9418da78 replay): captured objects are bound
    by their OWNED STATE, cycles are typed and deterministic."""

    def test_mutated_captured_object_changes_fingerprint_and_state(self):
        for box in (_Box(1), _Slotted(1)):
            with self.subTest(kind=type(box).__name__):

                def read(box=None, _captured=box):
                    return _captured.value

                def make(captured):
                    return lambda: captured.value

                function = make(box)
                before = security.function_fingerprint(function)
                state = security._state_fingerprint(function)
                cells = security._cells(function)
                self.assertEqual(function(), 1)
                box.value = 2
                self.assertEqual(function(), 2)
                # Identity alone cannot see it; the state does.
                self.assertTrue(security._same_cells(security._cells(function), cells))
                self.assertNotEqual(security.function_fingerprint(function), before)
                self.assertNotEqual(security._state_fingerprint(function), state)
                self.assertEqual(read(), 2)

    def test_self_referencing_containers_are_typed_deterministic_cycles(self):
        first = [1]
        first.append(first)
        second = [1]
        second.append(second)
        mapping = {"k": None}
        mapping["k"] = mapping
        self.assertEqual(
            security.value_fingerprint(first), security.value_fingerprint(second)
        )
        self.assertIn("cycle", repr(security.value_fingerprint(first)))
        self.assertIn("cycle", repr(security.value_fingerprint(mapping)))
        # A cycle is not confused with the same list holding a different tail.
        third = [1]
        third.append([1, third])
        self.assertNotEqual(
            security.value_fingerprint(first), security.value_fingerprint(third)
        )

        def captured():
            return first

        self.assertTrue(security.function_fingerprint(captured))
        # Too deep a structure refuses typed, never a raw RecursionError.
        deep = []
        for _ in range(5000):
            deep = [deep]
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.value_fingerprint(deep)
        self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)

    def test_values_without_bindable_state_refuse_typed(self):
        import threading

        for value in (threading.Lock(), iter(()), memoryview(b"x")):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    security.value_fingerprint(value)
                self.assertEqual(
                    raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE
                )

    def test_memoization_is_per_call_only(self):
        box = _Box(1)
        shared = (box, box)
        fingerprinter = security.Fingerprinter()
        first = fingerprinter.value(shared)
        self.assertEqual(fingerprinter.value(shared), first)
        box.value = 2
        # A NEW pass (as every producer_identity call makes) sees the change.
        self.assertNotEqual(security.value_fingerprint(shared), first)


@unittest.skipUnless(os.name == "posix", "POSIX renewal owners")
class InvokedClosureFingerprintCounters(unittest.TestCase):
    """Real producer/closure functions: an execution-relevant change that
    keeps ``co_code`` changes the producer identity (and the pinned closure
    refuses it)."""

    def test_stripped_exception_table_in_the_closure_changes_identity_and_refuses(
        self,
    ):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        # The held-stage context's generator function (the @contextmanager
        # wrapper's __wrapped__, reached through its cells).
        function = security.hold_owned_staging.__wrapped__
        original = function.__code__
        self.assertTrue(original.co_exceptiontable)
        before = step_module.producer_identity()
        function.__code__ = original.replace(co_exceptiontable=b"")
        try:
            self.assertEqual(function.__code__.co_code, original.co_code)
            self.assertNotEqual(step_module.producer_identity(), before)
            for owner in (framework, catalog):
                with self.assertRaises(ProjectLayoutPlanError):
                    owner._bindings()
        finally:
            function.__code__ = original
        self.assertEqual(step_module.producer_identity(), before)
        framework._bindings()
        catalog._bindings()

    def test_changed_default_in_the_closure_changes_identity_and_refuses(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        function = security.secured_filesystem.write_migration_file
        original = function.__defaults__
        before = step_module.producer_identity()
        function.__defaults__ = (0o644,)
        try:
            self.assertNotEqual(step_module.producer_identity(), before)
            for owner in (framework, catalog):
                with self.assertRaises(ProjectLayoutPlanError):
                    owner._bindings()
        finally:
            function.__defaults__ = original
        self.assertEqual(step_module.producer_identity(), before)

    def test_in_place_mutated_kwdefaults_in_the_closure_change_identity_and_refuse(
        self,
    ):
        # Same dict object, mutated in place: identity checks cannot see it.
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        keywords = security.native_security.native_security_identity.__kwdefaults__
        before = step_module.producer_identity()
        keywords["descriptor"] = 5
        try:
            self.assertFalse(security.closure_current())
            self.assertNotEqual(step_module.producer_identity(), before)
            for owner in (framework, catalog):
                with self.assertRaises(ProjectLayoutPlanError):
                    owner._bindings()
        finally:
            keywords["descriptor"] = None
        self.assertTrue(security.closure_current())
        self.assertEqual(step_module.producer_identity(), before)

    def test_producer_function_kwdefaults_and_closure_cells_change_identity(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog
        from literate_ai.adapters import project_layout_pair_publication as pub

        before = step_module.producer_identity()
        original = catalog._guard.__kwdefaults__
        catalog._guard.__kwdefaults__ = {**original, "recovering": True}
        try:
            self.assertNotEqual(step_module.producer_identity(), before)
        finally:
            catalog._guard.__kwdefaults__ = original
        self.assertEqual(step_module.producer_identity(), before)
        # A closure cell of the invoked publisher (its error type).
        cell = next(
            c
            for c in pub.publish_prepared_pair.__closure__
            if c.cell_contents is ProjectLayoutPlanError
        )
        cell.cell_contents = ValueError
        try:
            self.assertNotEqual(step_module.producer_identity(), before)
        finally:
            cell.cell_contents = ProjectLayoutPlanError
        self.assertEqual(step_module.producer_identity(), before)


_NORMAL_IDENTITY_SCRIPT = """
import json
from literate_ai.adapters import project_layout_renewal_step as step
first = step.producer_identity()
from literate_ai.adapters import project_layout_catalog_renewal as catalog
from literate_ai.adapters import project_layout_framework_renewal as framework
from literate_ai.adapters import project_layout_renewal_security as security
framework._bindings()
catalog._bindings()
print(json.dumps({
    "first": first,
    "second": step.producer_identity(),
    "closure_current": security.closure_current(),
}))
"""


def _normal_identity_in_fresh_process():
    """The REAL ``producer_identity()`` and both owners' ``_bindings()`` in a
    COLD interpreter (the running one), importing exactly as normal use does:
    the identity entry first, no test module or helper imported before it."""
    import json
    import sys

    root = Path(__file__).resolve().parents[2]
    environment = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join((str(root / "src"), str(root))),
    }
    completed = subprocess.run(
        [sys.executable, "-c", _NORMAL_IDENTITY_SCRIPT],
        capture_output=True,
        text=True,
        env=environment,
        cwd=str(root),
        timeout=300,
        check=False,
    )
    if completed.returncode:
        raise AssertionError(
            "normal producer_identity failed in a fresh process:\n"
            + completed.stderr[-4000:]
        )
    return json.loads(completed.stdout.strip().splitlines()[-1])


class NormalProducerIdentityTests(unittest.TestCase):
    """Normal identity entry SUCCEEDS on the running interpreter (Codex
    ce9/bc46 replay: on 3.15.2 it raised the typed unsupported-value refusal
    for ``dataclasses.MISSING``, a ``builtins.sentinel`` there)."""

    def test_real_producer_identity_and_owner_bindings_succeed_cold(self):
        import re

        first = _normal_identity_in_fresh_process()
        second = _normal_identity_in_fresh_process()
        self.assertRegex(first["first"], re.compile(r"^sha256:[0-9a-f]{64}$"))
        self.assertEqual(first["second"], first["first"])
        self.assertTrue(first["closure_current"])
        # Stable across fresh processes and equal to this (warm) process.
        self.assertEqual(second["first"], first["first"])
        self.assertEqual(step_module.producer_identity(), first["first"])


def _substitute_missing():
    import dataclasses

    kind = type(dataclasses.MISSING)
    try:
        return kind()  # 3.11-3.14: ``_MISSING_TYPE()``
    except TypeError:
        return kind("MISSING")  # 3.15: ``sentinel("MISSING")``


class ModuleMarkerBindingTests(unittest.TestCase):
    """``dataclasses.MISSING`` is bound as the verified module attribute
    ``("dataclasses", "MISSING")``; nothing else of its type, and no other
    sentinel or opaque value, gains a binding."""

    def test_missing_is_bound_by_owning_module_and_attribute(self):
        import dataclasses

        self.assertEqual(
            security.value_fingerprint(dataclasses.MISSING),
            ("marker", "dataclasses", "MISSING"),
        )

    def test_substituted_missing_refuses_typed(self):
        substitute = _substitute_missing()
        self.assertIsNot(substitute, __import__("dataclasses").MISSING)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.value_fingerprint(substitute)
        self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)
        self.assertIn("substituted", str(raised.exception))

    def test_replaced_module_attribute_refuses_the_original_typed(self):
        import dataclasses

        original = dataclasses.MISSING
        dataclasses.MISSING = _substitute_missing()
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                security.value_fingerprint(original)
            self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)
        finally:
            dataclasses.MISSING = original
        security.value_fingerprint(original)

    def test_substituted_missing_in_the_real_closure_refuses_producer_identity(self):
        # The REAL path Codex traced: publish_prepared_pair -> require ->
        # raw_current -> PreparedComponentLock.__dataclass_fields__ -> Field.
        import dataclasses

        from literate_ai.adapters.component_lock_operations import (
            PreparedComponentLock,
        )

        before = step_module.producer_identity()
        field = PreparedComponentLock.__dataclass_fields__["component_root"]
        self.assertIs(field.default, dataclasses.MISSING)
        field.default = _substitute_missing()
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                step_module.producer_identity()
            self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)
        finally:
            field.default = dataclasses.MISSING
        self.assertEqual(step_module.producer_identity(), before)

    @unittest.skipUnless(
        "sentinel" in dir(__import__("builtins")), "builtins.sentinel (3.15+)"
    )
    def test_other_sentinels_still_refuse_typed(self):
        import builtins
        import dataclasses

        for value in (dataclasses.KW_ONLY, builtins.sentinel("OTHER")):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    security.value_fingerprint(value)
                self.assertEqual(
                    raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE
                )

    @unittest.skipUnless(
        "frozendict" in dir(__import__("builtins")), "builtins.frozendict (3.15+)"
    )
    def test_frozendict_is_bound_by_contents_exact_type_only(self):
        import builtins

        frozendict = builtins.frozendict
        self.assertEqual(
            security.value_fingerprint(frozendict(a=1)),
            security.value_fingerprint(frozendict(a=1)),
        )
        self.assertNotEqual(
            security.value_fingerprint(frozendict(a=1)),
            security.value_fingerprint(frozendict(a=2)),
        )
        derived = type("Derived", (frozendict,), {})
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.value_fingerprint(derived(a=1))
        self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)


def _validator_cell(name):
    """The REAL closure cell ``name`` of ``raw_current`` inside the issued
    ``require_original_prepared_component_lock`` (``require``)."""
    from literate_ai.adapters import component_lock_operations as operations

    require = operations.require_original_prepared_component_lock
    raw_current = require.__closure__[
        require.__code__.co_freevars.index("raw_current")
    ].cell_contents
    return raw_current.__closure__[raw_current.__code__.co_freevars.index(name)]


_POPULATED_IDENTITY_SCRIPT = """
import json, sys
from pathlib import Path
from literate_ai.adapters import project_layout_renewal_step as step
empty = step.producer_identity()
from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters.component_lock_planning import FilesystemComponentLockPlanner
prepared = operations.prepare_component_lock(
    Path(sys.argv[1]), target="macos-host", flavors=("+macos", "+python"),
    flavor_roots=(Path(sys.argv[2]),), planner=FilesystemComponentLockPlanner())
live = sum(1 for r in operations._PREPARED_ADMISSIONS.values() if r[0]() is not None)
print(json.dumps({"empty": empty, "live": live, "populated": step.producer_identity()}))
"""


class AdmissionRegistryBindingTests(unittest.TestCase):
    """rs3 (cdb7f7c5b): in the REAL composer journey ``producer_identity``
    refused typed at ``publish_prepared_pair`` -> ``aliases`` -> ``require``
    -> ``raw_current`` -> ``registry`` (``component_lock_operations.
    _PREPARED_ADMISSIONS``) -> entry -> ``weakref.ref``: the custody table of
    live ``PreparedComponentLock`` issuances, empty in a fresh process. It is
    bound as the verified module attribute; its contents (which issuances are
    alive) are custody, never producer behaviour. Weak references and
    unknown values elsewhere still refuse."""

    def setUp(self):
        from literate_ai.adapters import component_lock_operations as operations
        from literate_ai.adapters.component_lock_planning import (
            FilesystemComponentLockPlanner,
        )
        from tests.support.fixtures_test_component_lock_planning import _fixture

        self.operations = operations
        self.registry = operations._PREPARED_ADMISSIONS
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.component, self.flavors = _fixture(Path(temporary.name) / "project")
        self.planner_type = FilesystemComponentLockPlanner
        self.baseline = step_module.producer_identity()

    def prepare(self):
        return self.operations.prepare_component_lock(
            self.component,
            target="macos-host",
            flavors=("+macos", "+python"),
            flavor_roots=(self.flavors,),
            planner=self.planner_type(),
        )

    def assertRefusesTyped(self):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            step_module.producer_identity()
        self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)

    def test_registry_is_bound_by_owning_module_and_attribute(self):
        self.assertIs(_validator_cell("registry").cell_contents, self.registry)
        self.assertEqual(
            security.value_fingerprint(self.registry),
            (
                "registry",
                "literate_ai.adapters.component_lock_operations",
                "_PREPARED_ADMISSIONS",
            ),
        )

    def test_populated_registry_identity_is_stable_and_lifetime_independent(self):
        import gc

        prepared = self.prepare()
        # The real journey's state: a live issuance (weak referent) admitted.
        self.assertIs(self.registry[id(prepared)][0](), prepared)
        self.assertEqual(step_module.producer_identity(), self.baseline)
        self.assertEqual(step_module.producer_identity(), self.baseline)
        # A second issuance, then the first referent DIES (plan -> apply).
        other = self.prepare()
        key = id(prepared)
        del prepared
        gc.collect()
        self.assertNotIn(key, self.registry)
        self.assertIn(id(other), self.registry)
        self.assertEqual(step_module.producer_identity(), self.baseline)
        del other
        gc.collect()
        self.assertEqual(step_module.producer_identity(), self.baseline)

    def test_mutated_admitted_referent_is_refused_by_custody_not_identity(self):
        prepared = self.prepare()
        self.operations.require_original_prepared_component_lock(prepared)
        original = prepared.component_root
        object.__setattr__(prepared, "component_root", original.parent)
        try:
            # Custody (the registry's own validator) refuses the mutation ...
            with self.assertRaises(
                self.operations.ComponentLockPlanningError
            ) as raised:
                self.operations.require_original_prepared_component_lock(prepared)
            self.assertEqual(raised.exception.code, "component_lock.preparation_origin")
            # ... which is not producer behaviour: the identity is unchanged.
            self.assertEqual(step_module.producer_identity(), self.baseline)
        finally:
            object.__setattr__(prepared, "component_root", original)
        self.operations.require_original_prepared_component_lock(prepared)

    def test_substituted_module_registry_refuses_typed(self):
        prepared = self.prepare()
        with patch.object(self.operations, "_PREPARED_ADMISSIONS", dict(self.registry)):
            self.assertRefusesTyped()
            with self.assertRaises(self.operations.ComponentLockPlanningError):
                self.operations.require_original_prepared_component_lock(prepared)
        self.assertEqual(step_module.producer_identity(), self.baseline)

    def test_substituted_closure_registry_changes_identity_or_refuses(self):
        prepared = self.prepare()
        cell = _validator_cell("registry")
        try:
            # A copy holding the live entry: its weak reference refuses typed.
            cell.cell_contents = dict(self.registry)
            self.assertRefusesTyped()
            # An EMPTY substitute is bound by contents: a different identity.
            cell.cell_contents = {}
            self.assertNotEqual(step_module.producer_identity(), self.baseline)
        finally:
            cell.cell_contents = self.registry
        self.assertEqual(step_module.producer_identity(), self.baseline)
        self.operations.require_original_prepared_component_lock(prepared)

    def test_replaced_owning_module_in_sys_modules_refuses_typed(self):
        import sys

        name = self.operations.__name__
        replacement = types.ModuleType(name)
        replacement._PREPARED_ADMISSIONS = self.registry
        with patch.dict(sys.modules, {name: replacement}):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                security.value_fingerprint(self.registry)
            self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)
        self.assertEqual(security.value_fingerprint(self.registry)[0], "registry")

    def test_populated_registry_identity_is_stable_across_fresh_processes(self):
        import json
        import sys

        root = Path(__file__).resolve().parents[2]
        environment = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join((str(root / "src"), str(root))),
        }
        runs = []
        for _run in range(2):
            completed = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    _POPULATED_IDENTITY_SCRIPT,
                    str(self.component),
                    str(self.flavors),
                ],
                capture_output=True,
                text=True,
                env=environment,
                cwd=str(root),
                timeout=300,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr[-4000:])
            runs.append(json.loads(completed.stdout.strip().splitlines()[-1]))
        for run in runs:
            self.assertGreater(run["live"], 0)
            self.assertEqual(run["populated"], run["empty"])
        self.assertEqual(runs[0]["populated"], runs[1]["populated"])
        self.assertEqual(runs[0]["populated"], self.baseline)

    def test_weak_references_outside_the_registry_still_refuse(self):
        import weakref

        prepared = self.prepare()
        for value in (
            weakref.ref(prepared),
            {1: weakref.ref(prepared)},
            dict(self.registry),
            weakref.WeakValueDictionary(),
        ):
            with self.subTest(value=type(value).__qualname__):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    security.value_fingerprint(value)
                self.assertEqual(
                    raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE
                )


_FRESH_IDENTITY_SCRIPT = """
from literate_ai.adapters import project_layout_renewal_security as security
from literate_ai.adapters import project_layout_renewal_step as step
assert security.closure_current()
print(step.producer_identity())
"""


class HeldStageContextBindingTests(unittest.TestCase):
    """Integration-2 (core-15 held stage; Codex
    codex-int2-held-context-identity-counter.json): the semantic closure
    reaches ``project_layout_filesystem._HELD_STAGE``, a ``ContextVar`` with no
    bindable semantic state. It is bound EXACTLY as the original object by its
    owning module and attribute (like ``_PREPARED_ADMISSIONS`` and
    ``dataclasses.MISSING``); its held value (open descriptors) is never
    serialized. Foreign or rebound contexts refuse typed, and the functions
    that read and set it stay bound by code."""

    def setUp(self):
        self.filesystem = security.secured_filesystem
        self.original = self.filesystem._HELD_STAGE
        self.baseline = step_module.producer_identity()

    def assertRefusesTyped(self, function, *args):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            function(*args)
        self.assertEqual(raised.exception.code, security.UNSUPPORTED_IDENTITY_VALUE)

    def test_original_context_is_bound_by_owning_module_and_attribute(self):
        found = security.Fingerprinter()
        self.assertEqual(
            found._describe(self.original, type(self.original)),
            ("context", self.filesystem.__name__, "_HELD_STAGE", self.original.name),
        )

    def test_held_value_never_changes_the_identity(self):
        # Inside a real held stage the context holds open descriptors; the
        # identity is unchanged (the value is custody, never serialized).
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve() / "literate"
            parent.mkdir()
            with security.hold_owned_staging(
                parent, ".renewal-test-", ("before",), framework._fail
            ):
                self.assertTrue(self.original.get())
                self.assertEqual(step_module.producer_identity(), self.baseline)
        self.assertEqual(self.original.get(), ())
        self.assertEqual(step_module.producer_identity(), self.baseline)

    def test_foreign_context_var_refuses_typed(self):
        import contextvars

        foreign = contextvars.ContextVar("project_layout_held_stage", default=())
        self.assertRefusesTyped(security.value_fingerprint, foreign)
        self.assertRefusesTyped(security.value_fingerprint, {"slot": foreign})

    def test_rebound_module_attribute_refuses_original_and_closure(self):
        import contextvars

        foreign = contextvars.ContextVar("project_layout_held_stage", default=())
        with patch.object(self.filesystem, "_HELD_STAGE", foreign):
            # The original is no longer the live attribute: refused typed.
            self.assertRefusesTyped(security.value_fingerprint, self.original)
            # The closure now reaches the foreign object: refused typed.
            self.assertRefusesTyped(step_module.producer_identity)
            self.assertFalse(security.closure_current())
            with self.assertRaises(ProjectLayoutPlanError):
                framework._bindings()
        self.assertTrue(security.closure_current())
        self.assertEqual(step_module.producer_identity(), self.baseline)

    def test_context_consumers_stay_bound_by_code(self):
        # The readers/setters of the context are pinned functions: a changed
        # consumer changes the identity and refuses the closure.
        for function in (
            self.filesystem._held_parent,
            self.filesystem.hold_witnessed_staging.__wrapped__,
        ):
            with self.subTest(function=function.__qualname__):
                original = function.__code__
                function.__code__ = original.replace(
                    co_consts=(*original.co_consts, "changed")
                )
                try:
                    self.assertNotEqual(step_module.producer_identity(), self.baseline)
                    self.assertFalse(security.closure_current())
                finally:
                    function.__code__ = original
        self.assertEqual(step_module.producer_identity(), self.baseline)

    def test_producer_identity_succeeds_in_fresh_processes(self):
        import sys

        root = Path(__file__).resolve().parents[2]
        environment = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join((str(root / "src"), str(root))),
        }
        identities = []
        for _run in range(2):
            completed = subprocess.run(
                [sys.executable, "-c", _FRESH_IDENTITY_SCRIPT],
                capture_output=True,
                text=True,
                env=environment,
                cwd=str(root),
                timeout=300,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr[-4000:])
            identities.append(completed.stdout.strip().splitlines()[-1])
        self.assertEqual(identities[0], identities[1])
        self.assertEqual(identities[0], self.baseline)


if __name__ == "__main__":
    unittest.main()

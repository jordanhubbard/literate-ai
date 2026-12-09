"""R1 read owners of the catalog currentness path (C.OBSERVE), in memory.

Each owner's I/O is modelled by patching the primitive or store it wraps; no
disk is touched. Per owner: transparent without a ledger; recorded; the same
outcome under strict serving with the primitive BLOCKED (the I/O-guard
harness mode); an equal fresh OBSERVE; and a changed answer (including
negative -> positive) is a difference. The shared-state ledger mode used for
identity-bound Component stores is covered with its pre-call argument check.

Completeness of the owner set over a REAL catalog plan is not proved here:
that is the disk catalog guard (tests/critical/test_project_layout_observe_derive.py),
which is owed. ``CATALOG_OBSERVATION_PROVEN`` stays False.
"""

from __future__ import annotations

import contextlib
import dataclasses
import inspect
import io
import os
import stat
import types
import unittest
from pathlib import PurePosixPath
from unittest import mock

from literate_ai.adapters import component_locks as locks
from literate_ai.adapters import component_namespace as namespace
from literate_ai.adapters import component_resolution_audits as audits
from literate_ai.adapters import (
    project_layout_catalog_predecessor as catalog_predecessor,
)
from literate_ai.adapters import project_layout_catalog_replacement as replacement
from literate_ai.adapters import project_layout_component_transition as t
from literate_ai.adapters import project_layout_framework_predecessor as framework
from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters import project_layout_native_security as security
from literate_ai.adapters import project_layout_observation as ledger
from literate_ai.adapters import project_layout_predecessor as predecessors
from literate_ai.adapters.project_layout_observation import (
    observe_again,
    recording,
    serving,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_DIR = stat.S_IFDIR | 0o755
_REG = stat.S_IFREG | 0o644


def _stat(mode, ino, size=0, dev=7):
    return os.stat_result((mode, ino, dev, 1, 0, 0, size, 0, 0, 0))


class _Model:
    """An in-memory namespace: path -> (stat, bytes); env; and a block."""

    def __init__(self):
        self.nodes = {}
        self.env = {}
        self.blocked = False
        self.reads = []

    def touch(self, what):
        if self.blocked:
            raise AssertionError(f"guarded primitive reached: {what}")
        self.reads.append(what)

    def lstat(self, path):
        self.touch(("lstat", str(path)))
        if str(path) not in self.nodes:
            raise FileNotFoundError(2, "No such file or directory", str(path))
        return self.nodes[str(path)][0]

    def data(self, path):
        self.touch(("read", str(path)))
        return self.nodes[str(path)][1]


M = _Model()


class _P(PurePosixPath):
    """A modelled path: encoded as a path (a leaf); reads go to ``M``."""

    def lstat(self):
        return M.lstat(self)

    def open(self, mode="r"):
        return io.BytesIO(M.data(self))


def _outcome(call):
    try:
        return ("ok", call())
    except Exception as exc:  # the outcome, exceptions included
        return ("raised", type(exc).__name__, str(exc))


class _OwnerCase(unittest.TestCase):
    def setUp(self):
        M.nodes, M.env, M.blocked, M.reads = {}, {}, False, []

    def owner_contract(self, call, change, names):
        """The four owner properties, plus the changed answer."""
        plain = _outcome(call)
        with recording() as record:
            value = _outcome(call)
        self.assertEqual(value, plain)  # transparent
        observation = record.observation(value)
        self.assertIsNotNone(observation, "outcome must be observable")
        self.assertEqual([o.name for o in observation.outcomes], names)
        M.blocked = True
        try:
            with serving(observation.outcomes, live=False):
                self.assertEqual(_outcome(call), value)  # strict, no I/O
        finally:
            M.blocked = False
        equal, _fresh = observe_again(observation)
        self.assertTrue(equal)
        change()
        equal, fresh = observe_again(observation)
        self.assertFalse(equal, "a changed answer must be a difference")
        # The full proof resumes on the fresh outcomes: its own result.
        with serving(fresh, live=True):
            self.assertEqual(_outcome(call), _outcome(call))
        return observation


class FilesystemOwnerTests(_OwnerCase):
    def test_lstat_positive_and_negative(self):
        M.nodes["/r/a"] = (_stat(_DIR, 1), b"")
        obs = self.owner_contract(
            lambda: t._node(_P("/r/a")),
            lambda: M.nodes.update({"/r/a": (_stat(_DIR, 2), b"")}),
            ["component_transition.lstat"],
        )
        self.assertEqual(obs.outcomes[0].result.st_ino, 1)
        # negative -> positive
        self.owner_contract(
            lambda: t._node(_P("/r/missing")),
            lambda: M.nodes.update({"/r/missing": (_stat(_REG, 3), b"")}),
            ["component_transition.lstat"],
        )

    def test_require_safe_directory(self):
        def safe(path, allow_missing=False):
            M.lstat(path)
            if M.nodes[str(path)][0].st_mode != _DIR:
                raise t.UnsafeFilesystemPathError(f"unsafe: {path}")
            return path

        M.nodes["/r"] = (_stat(_DIR, 1), b"")
        with mock.patch.object(t, "require_safe_directory", safe):
            self.owner_contract(
                lambda: t._safe_directory(_P("/r")),
                lambda: M.nodes.update({"/r": (_stat(_REG, 1), b"")}),
                ["filesystem.require_safe_directory"],
            )

    def test_lexists_and_environment(self):
        fake = types.SimpleNamespace(
            path=types.SimpleNamespace(
                lexists=lambda p: (M.touch(("lexists", str(p))), str(p) in M.nodes)[1]
            ),
            environ=types.SimpleNamespace(
                get=lambda k: (M.touch(("env", k)), M.env.get(k))[1]
            ),
        )
        with mock.patch.object(t, "os", fake):
            self.owner_contract(  # negative -> positive search
                lambda: t._lexists(_P("/r/litai")),
                lambda: M.nodes.update({"/r/litai": (_stat(_DIR, 9), b"")}),
                ["os.path.lexists"],
            )
            self.owner_contract(
                t._matrix_cell_root,
                lambda: M.env.update({"LITAI_MATRIX_CELL_ROOT": "/cell"}),
                ["os.environ.LITAI_MATRIX_CELL_ROOT"],
            )

    def test_recorded_census(self):
        def entry(name):
            return types.SimpleNamespace(
                name=name,
                stat=lambda follow_symlinks=False: M.lstat("/c/" + name),
            )

        class _Scan:
            def __init__(self, path):
                M.touch(("scandir", str(path)))
                self.names = sorted(
                    k.rsplit("/", 1)[1] for k in M.nodes if k.startswith("/c/")
                )

            def __enter__(self):
                return iter(entry(name) for name in self.names)

            def __exit__(self, *exc):
                return False

        M.nodes["/c/component.md"] = (_stat(_REG, 4), b"")
        fake = types.SimpleNamespace(scandir=_Scan)
        selected = frozenset({"component.md", "component.lock.json"})
        with mock.patch.object(t, "os", fake):
            self.owner_contract(
                lambda: t._recorded_census(_P("/c"), selected),
                lambda: M.nodes.update(
                    {"/c/component.lock.json": (_stat(_REG, 5), b"")}
                ),
                ["component_transition.recorded_census"],
            )
            M.nodes.pop("/c/component.lock.json")
            # An unrelated member refuses inside the owner (typed, recorded);
            # its removal is a difference.
            M.nodes["/c/zz-unrelated"] = (_stat(_REG, 6), b"")
            self.owner_contract(
                lambda: t._recorded_census(_P("/c"), selected),
                lambda: M.nodes.pop("/c/zz-unrelated"),
                ["component_transition.recorded_census"],
            )


@dataclasses.dataclass(frozen=True)
class _Snapshot:
    root: object
    content: bytes
    definition: tuple
    directory_binding: object
    manifest_path: object


class StoreAndCatalogOwnerTests(_OwnerCase):
    def test_project_read_and_project_current(self):
        def read(store):
            M.touch(("project", str(store.root)))
            return _Snapshot(store.root, M.data("/p/manifest"), ("d",), None, "/p/m")

        M.nodes["/p/manifest"] = (_stat(_REG, 1), b"one")
        expected = _Snapshot(_P("/p"), b"one", ("d",), None, "/p/m")
        with mock.patch.object(t, "_PROJECT_READ", read):
            self.owner_contract(
                lambda: t._project_current(expected),
                lambda: M.nodes.update({"/p/manifest": (_stat(_REG, 1), b"two")}),
                ["projects.read"],
            )
            with self.assertRaises(ProjectLayoutPlanError):
                t._project_current(expected)  # the DERIVE refusal is unchanged

    def test_catalog_load_content_and_currentness(self):
        @dataclasses.dataclass(frozen=True)
        class _Catalog:
            root: object
            authorings: tuple

        def load(reader, component):
            M.touch(("catalog", str(component)))
            return _Catalog(component, (M.data(str(component) + "/component.md"),))

        def content(catalog, identity):
            return M.data(str(catalog.root) + "/component.md")

        def current(catalog):
            if (M.data(str(catalog.root) + "/component.md"),) != catalog.authorings:
                raise t.ComponentLockPlanningError("component_lock.stale", "changed")

        M.nodes["/c/component.md"] = (_stat(_REG, 1), b"v1")
        with mock.patch.multiple(
            t,
            _LOAD_CATALOG=load,
            _CATALOG_CONTENT=content,
            _CATALOG_CURRENT=current,
            FilesystemLockedGenerationAuthorityReader=lambda: None,
        ):

            def derive():
                catalog = t._load_catalog(_P("/c"))
                data = t._catalog_content(catalog, "sha256:x")
                t._catalog_current(catalog)
                return catalog.root, data

            self.owner_contract(
                derive,
                lambda: M.nodes.update({"/c/component.md": (_stat(_REG, 1), b"v2")}),
                [
                    "component_catalog.load",
                    "component_catalog.authoring_content",
                    "component_catalog.require_unchanged",
                ],
            )

    def test_locked_input_closure(self):
        class _Closure:
            def require_unchanged(self):
                if M.data("/c/pin") != b"pinned":
                    raise t.ComponentLockPlanningError("component_lock.stale", "pin")

        M.nodes["/c/pin"] = (_stat(_REG, 1), b"pinned")
        with mock.patch.object(t, "_CLOSURE", lambda *a, **k: _Closure()):
            self.owner_contract(
                lambda: t._closure_current(
                    ("catalog",), ("lock",), _P("/c/l"), _P("/c")
                ),
                lambda: M.nodes.update({"/c/pin": (_stat(_REG, 1), b"moved")}),
                ["component_catalog.locked_input_closure"],
            )

    def test_store_constructors_are_owners(self):
        @dataclasses.dataclass(frozen=True)
        class _Store:
            root: object
            target: object = None

        def lock_store(component):
            M.lstat(component)
            return _Store(component)

        def audit_store(component, target):
            M.lstat(component)
            return _Store(component, target)

        M.nodes["/c"] = (_stat(_DIR, 1), b"")
        with mock.patch.multiple(
            t, ComponentLockStore=lock_store, ComponentResolutionAuditStore=audit_store
        ):
            self.owner_contract(  # positive -> negative
                lambda: (t._lock_store(_P("/c")), t._audit_store(_P("/c"), "main")),
                lambda: M.nodes.pop("/c"),
                ["component_locks.store", "component_resolution_audits.store"],
            )


def _bare_store(cls, root, **extra):
    store = object.__new__(cls)
    store.root = store.storage_root = root
    store.path = root / (
        "component.lock.json" if cls is locks.ComponentLockStore else "a.json"
    )
    store.write_lock_path = root / ".w"
    for name, value in extra.items():
        setattr(store, name, value)
    return store


class StoreByteReadOwnerTests(_OwnerCase):
    """``_read_bytes`` of both original stores is the read owner; parsing
    (``read``/``read_from_catalog``/``_parse_canonical``) stays DERIVE."""

    def test_registration(self):
        for cls, name in (
            (locks.ComponentLockStore, "component_locks.read_bytes"),
            (
                audits.ComponentResolutionAuditStore,
                "component_resolution_audits.read_bytes",
            ),
        ):
            self.assertEqual(cls.__dict__["_read_bytes"].__observed_owner__, name)
            self.assertIn(cls, ledger._SHARED)
            self.assertIs(ledger._STATE[cls], namespace.observed_store_state)

    def _contract(self, cls, error):
        root = _P("/s")
        store = _bare_store(cls, root, operation_lock_path=root / ".o")
        with mock.patch.object(cls, "_require_root_current", lambda self: None):
            # negative (absent -> None) then positive
            self.owner_contract(
                lambda: store.snapshot().content,
                lambda: M.nodes.update({str(store.path): (_stat(_REG, 2, 3), b"abc")}),
                [cls.__dict__["_read_bytes"].__observed_owner__],
            )
            # positive bytes change
            self.owner_contract(
                lambda: store.snapshot().content,
                lambda: M.nodes.update({str(store.path): (_stat(_REG, 2, 3), b"xyz")}),
                [cls.__dict__["_read_bytes"].__observed_owner__],
            )
            # required read: typed missing error is the recorded outcome
            M.nodes.pop(str(store.path))
            self.owner_contract(
                lambda: store._read_bytes(required=True),
                lambda: M.nodes.update({str(store.path): (_stat(_REG, 2, 1), b"q")}),
                [cls.__dict__["_read_bytes"].__observed_owner__],
            )
            with self.assertRaises(error):
                M.nodes.pop(str(store.path))
                store._read_bytes(required=True)

    def test_lock_store_bytes(self):
        self._contract(locks.ComponentLockStore, locks.ComponentLockStoreError)

    def test_audit_store_bytes(self):
        self._contract(
            audits.ComponentResolutionAuditStore,
            audits.ComponentResolutionAuditStoreError,
        )

    def test_store_binding_is_encoded_state(self):
        store = _bare_store(locks.ComponentLockStore, _P("/s"))
        self.assertEqual(namespace.observed_store_state(store)["binding"], None)
        before = ledger.canonical(store)
        with mock.patch.dict(
            namespace._BOUND, {id(store): (lambda: store, ("bound", 1))}
        ):
            self.assertNotEqual(ledger.canonical(store), before)


class SharedStateLedgerTests(unittest.TestCase):
    """``observable_state(..., shared=True)``: encoded by state, never copied;
    a state change after recording is a difference decided BEFORE the call."""

    class Bound:
        def __init__(self, root):
            self.root = root

    @classmethod
    def setUpClass(cls):
        ledger.observable_state(cls.Bound, shared=True)

    def test_shared_object_is_not_copied_and_change_is_precheck_difference(self):
        calls = []

        @ledger.observed("model.bound_read")
        def read(owner):
            calls.append(owner.root)
            return len(owner.root)

        owner = self.Bound("abc")
        with recording() as record:
            value = read(owner)
        observation = record.observation(value)
        self.assertIs(observation.outcomes[0].args[0], owner)
        self.assertTrue(observe_again(observation)[0])
        self.assertEqual(calls, ["abc", "abc"])
        owner.root = "abcd"  # the bound owner changed after it was recorded
        equal, fresh = observe_again(observation)
        self.assertFalse(equal)
        self.assertEqual(fresh, [])
        self.assertEqual(calls, ["abc", "abc"], "no read with changed arguments")

    def test_strict_serving_delivers_the_same_object(self):
        @ledger.observed("model.bound_make")
        def make(root):
            return self.Bound(root)

        with recording() as record:
            made = make("r")
        observation = record.observation(made)
        with serving(observation.outcomes, live=False):
            self.assertIs(make("r"), made)


class NamespaceAndSecurityOwnerTests(_OwnerCase):
    def test_source_namespace_native_outer_to_inner(self):
        root = _P("/r")
        M.nodes.update(
            {
                "/r": (_stat(_DIR, 1), b""),
                "/r/components": (_stat(_DIR, 2), b""),
                "/r/components/a": (_stat(_DIR, 3), b""),
                "/r/litai": (_stat(_DIR, 4), b""),
            }
        )
        binding = ((7, 1, _DIR), (7, 4, _DIR))
        snapshot = types.SimpleNamespace(root=root, directory_binding=binding)
        context = types.SimpleNamespace(
            root=root, framework_root=root / "litai", directory_binding=binding
        )
        observations = {
            "components": {"kind": "directory", "stamp": (7, 2, _DIR)},
            "components/a": {"kind": "directory", "stamp": (7, 3, _DIR)},
        }
        with mock.patch.object(t, "require_safe_directory", lambda p: M.lstat(p)):
            self.owner_contract(
                lambda: t._require_original_source_namespace(
                    snapshot, context, "components/a", observations
                ),
                lambda: M.nodes.update({"/r/components": (_stat(_DIR, 22), b"")}),
                [
                    "filesystem.require_safe_directory",
                    "component_transition.lstat",
                    "component_transition.lstat",
                    "component_transition.lstat",
                    "filesystem.require_safe_directory",
                    "component_transition.lstat",
                ],
            )

    def test_source_namespace_predecessor_negative_search(self):
        root = _P("/r")
        M.nodes["/r"] = (_stat(_DIR, 1), b"")
        M.nodes["/r/c"] = (_stat(_DIR, 2), b"")
        snapshot = types.SimpleNamespace(root=root, directory_binding=None)
        context = types.SimpleNamespace(
            root=root, framework_root=root / "litai", directory_binding=None
        )
        issued = types.SimpleNamespace(root_node=(7, 1, _DIR))

        def planned_token(predecessor, name, *, retained):
            self.assertIs(predecessor, issued)
            self.assertEqual(name, "litai")
            self.assertIs(retained, True)
            return {}

        with (
            mock.patch.object(t, "require_safe_directory", lambda p: M.lstat(p)),
            mock.patch.object(predecessors, "predecessor_for", lambda s, c: issued),
            mock.patch.object(predecessors, "planned_directory_token", planned_token),
            mock.patch.object(
                t,
                "os",
                types.SimpleNamespace(
                    path=types.SimpleNamespace(
                        lexists=lambda p: (
                            M.touch(("lexists", str(p))),
                            str(p) in M.nodes,
                        )[1]
                    )
                ),
            ),
        ):
            self.owner_contract(  # planned framework root absent -> present
                lambda: t._require_original_source_namespace(
                    snapshot,
                    context,
                    "c",
                    {"c": {"kind": "directory", "stamp": (7, 2, _DIR)}},
                ),
                lambda: M.nodes.update({"/r/litai": (_stat(_DIR, 4), b"")}),
                [
                    "filesystem.require_safe_directory",
                    "component_transition.lstat",
                    "component_transition.lstat",
                    "os.path.lexists",
                ],
            )

    def test_classes_current_is_reobserved(self):
        with recording() as record:
            t._classes_current()
        observation = record.observation("value")
        self.assertEqual(
            [o.name for o in observation.outcomes],
            ["component_transition.classes_current"],
        )
        self.assertTrue(observe_again(observation)[0])
        t.ProjectContext._r1_probe = 1  # a descriptor change between boundaries
        try:
            self.assertFalse(observe_again(observation)[0])
        finally:
            del t.ProjectContext._r1_probe
        self.assertTrue(observe_again(observation)[0])

    def test_view_security_native_read(self):
        def identity(path):
            M.touch(("security", str(path)))
            return {"kind": "posix", "mode": M.lstat(path).st_mode & 0o777}

        M.nodes["/r/x"] = (_stat(_REG, 1), b"")
        with mock.patch.object(security, "native_security_identity", identity):
            self.owner_contract(
                lambda: framework._view_security(None, "/r", "x"),
                lambda: M.nodes.update({"/r/x": (_stat(stat.S_IFREG | 0o600, 1), b"")}),
                ["native_security.identity"],
            )


class ChargedProbeOwnerTests(_OwnerCase):
    """Codex strict-guard finding (journey1 S1 tree): migration.charged_probe
    took the primitive (os.lstat / os.path.lexists) as an owner ARGUMENT, so a
    guarded primitive changed the key and strict serving raised
    ObservationMismatch at owner 18 with no I/O. The probe kind is now a
    fixed owner name and the primitive is resolved inside the owner."""

    def _fake_os(self, charges):
        def lstat(path):
            charges.append(("probe", str(path)))
            return M.lstat(path)

        def lexists(path):
            charges.append(("probe", str(path)))
            M.touch(("lexists", str(path)))
            return str(path) in M.nodes

        return types.SimpleNamespace(
            lstat=lstat, path=types.SimpleNamespace(lexists=lexists)
        )

    def test_no_callable_in_the_owner_key(self):
        for owner in (migration._charged_lstat, migration._charged_lexists):
            self.assertEqual(
                list(inspect.signature(owner).parameters), ["root", "relative"]
            )
        self.assertFalse(hasattr(migration, "_charged"))

    def test_charged_probes_with_the_primitive_replaced_by_a_guard(self):
        from literate_ai.adapters.project_layout_planning import _CAPTURE_CHARGE

        charges = []
        token = _CAPTURE_CHARGE.set(lambda root, rel: charges.append(("charge", rel)))
        M.nodes["/r/a.md"] = (_stat(_REG, 1), b"")
        try:
            with mock.patch.object(migration, "os", self._fake_os(charges)):

                def derive():
                    present = migration._charged_lexists(_P("/r"), "x/.git")
                    node = migration._charged_lstat(_P("/r"), "a.md")
                    return present, node.st_ino

                with recording() as record:
                    value = derive()
                # Charging precedes each probe, in the original order.
                self.assertEqual(
                    charges,
                    [
                        ("charge", "x/.git"),
                        ("probe", "/r/x/.git"),
                        ("charge", "a.md"),
                        ("probe", "/r/a.md"),
                    ],
                )
                observation = record.observation(value)
                self.assertEqual(
                    [o.name for o in observation.outcomes],
                    ["migration.charged_lexists", "migration.charged_lstat"],
                )
            # The strict guard REPLACES the primitives with different
            # callables: the keys are unchanged and nothing is executed.
            guard = types.SimpleNamespace(
                lstat=lambda p: self.fail("guarded lstat reached"),
                path=types.SimpleNamespace(
                    lexists=lambda p: self.fail("guarded lexists reached")
                ),
            )
            with mock.patch.object(migration, "os", guard):
                with serving(observation.outcomes, live=False):
                    self.assertEqual(derive(), value)
            with mock.patch.object(migration, "os", self._fake_os([])):
                self.assertTrue(observe_again(observation)[0])
                M.nodes["/r/x/.git"] = (_stat(_DIR, 5), b"")  # negative -> positive
                self.assertFalse(observe_again(observation)[0])
        finally:
            _CAPTURE_CHARGE.reset(token)


class InstalledResourceOwnerTests(_OwnerCase):
    """Codex strict-guard finding (journey1 S1 tree, catalog plan_again):
    the reviewed-replacement authority read the installed origin and the
    packaged ``catalog_replacements`` tree (is_dir, native root before and
    after, bounded capture) inside the DERIVE. ``installed_framework_tree``
    is now ONE owner over that whole observation (absent case included);
    ``installed_origin`` is an owner for its other caller."""

    def setUp(self):
        super().setUp()
        self.origin = self._origin("a")

    @staticmethod
    def _origin(digit):
        from literate_ai.contracts import ProjectInitializationOrigin

        return ProjectInitializationOrigin(
            "https://github.com/example/framework", digit * 40, "literate-ai", "1.3.1"
        )

    def _patches(self):
        from literate_ai.adapters import project_layout_framework_resources as res
        from literate_ai.adapters import project_layout_planning as planning

        def origin():
            M.touch(("origin",))
            return self.origin

        def native_root(root, original=None):
            node = M.lstat(root)
            value = (node.st_dev, node.st_ino, node.st_mode)
            if original is not None and value != original:
                raise ProjectLayoutPlanError(
                    "framework_resources_unavailable", "resource root replaced"
                )
            return value

        def capture(root, *, selected_scopes):
            M.touch(("capture", str(root)))
            if self.replace_after_capture:
                M.nodes[str(root)] = (_stat(_DIR, 99), b"")
            return {}, {
                path: M.nodes[str(root) + "/" + path][1]
                for path in selected_scopes
                if str(root) + "/" + path in M.nodes
            }

        self.replace_after_capture = False
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(res, "_read_current_origin", origin))
        stack.enter_context(mock.patch.object(res, "_native_root", native_root))
        stack.enter_context(mock.patch.object(planning, "_capture", capture))
        return stack

    def _tree(self):
        tree = replacement.installed_framework_tree(resource_root=_Q("/pkg/cr"))
        return (tree.origin, dict(tree.files))

    def test_absent_resource_tree_then_present(self):
        with self._patches():
            obs = self.owner_contract(  # typed refusal recorded; then present
                self._tree,
                lambda: M.nodes.update({"/pkg/cr": (_stat(_DIR, 8), b"")}),
                ["catalog_replacement.installed_framework_tree"],
            )
        self.assertEqual(
            obs.outcomes[0].raised.code,
            "project.layout.catalog_replacement_unavailable",
        )

    def test_packaged_bytes_and_origin_changes_are_differences(self):
        provenance = "/pkg/cr/" + replacement.PROVENANCE
        M.nodes["/pkg/cr"] = (_stat(_DIR, 8), b"")
        M.nodes[provenance] = (_stat(_REG, 9), b"{}")
        name = ["catalog_replacement.installed_framework_tree"]
        with self._patches():
            self.owner_contract(
                self._tree,
                lambda: M.nodes.update({provenance: (_stat(_REG, 9), b"{ }")}),
                name,
            )
            M.nodes[provenance] = (_stat(_REG, 9), b"{}")
            self.owner_contract(
                self._tree, lambda: setattr(self, "origin", self._origin("b")), name
            )
            self.owner_contract(
                lambda: replacement.installed_origin().git_revision,
                lambda: setattr(self, "origin", self._origin("c")),
                ["catalog_replacement.installed_origin"],
            )

    def test_native_root_replaced_during_capture_is_the_typed_refusal(self):
        M.nodes["/pkg/cr"] = (_stat(_DIR, 8), b"")
        with self._patches():
            self.replace_after_capture = True
            with recording() as record:
                value = _outcome(self._tree)
            self.assertEqual(value[0], "raised")
            self.assertIn("replaced", value[2])
            observation = record.observation(value)
            self.assertIsNotNone(observation)
            M.blocked = True
            try:
                with serving(observation.outcomes, live=False):
                    self.assertEqual(_outcome(self._tree), value)
            finally:
                M.blocked = False


class _Q(_P):
    """A modelled package resource root (``is_dir`` from the model)."""

    def is_dir(self):
        M.touch(("is_dir", str(self)))
        return str(self) in M.nodes and M.nodes[str(self)][0].st_mode == _DIR


class SelectionEquivalenceContractTests(unittest.TestCase):
    """Codex finding: the strict catalog DERIVE's selection is not canonical
    (component_endpoints carry the producer transition's callbacks). The
    contract compares every field by DATA, and the two transition callbacks
    by ISSUANCE AUTHORITY (factory admission + the factory's own code)."""

    def test_contract_names_every_field(self):
        from literate_ai.adapters import project_layout_catalog_continuation as c

        self.assertEqual(
            {f.name for f in dataclasses.fields(c.CatalogContinuationSelection)},
            {*c.SELECTION_DATA_FIELDS, "component_endpoints"},
        )
        self.assertEqual(
            {f.name for f in dataclasses.fields(c.CatalogComponentEndpoint)},
            {*c.ENDPOINT_DATA_FIELDS, "producer_transition"},
        )
        self.assertEqual(
            {f.name for f in dataclasses.fields(t.ComponentLayoutProducerTransition)},
            {*t.TRANSITION_DATA_FIELDS, *(f for f, _ in t.TRANSITION_AUTHORITY_FIELDS)},
        )
        for name in ("source_current", "destination_current"):
            code = t._ISSUED_CALLBACK_CODES[name]
            self.assertEqual(
                code.co_qualname,
                f"_observe_component_layout_transition.<locals>.{name}",
            )

    def _transition(self, source_guard, destination_guard):
        values = dict.fromkeys(t.TRANSITION_DATA_FIELDS)
        values.update(source_root="c/a", destination_root="litai/c/a")
        return t.ComponentLayoutProducerTransition(
            **{
                name: values.get(name)
                for name in (
                    f.name
                    for f in dataclasses.fields(t.ComponentLayoutProducerTransition)
                )
                if name not in ("_source_guard", "_destination_guard")
            },
            _source_guard=source_guard,
            _destination_guard=destination_guard,
        )

    @staticmethod
    def _code(name):
        (code,) = [c for c in t._factory_codes() if c.co_name == name]
        return code

    def _issued(self, name, contents=None):
        """A function of the factory's OWN nested code, with real cells."""
        code = self._code(name)
        cells = tuple(
            types.CellType(None if contents is None else contents.get(var))
            for var in code.co_freevars
        )
        defaults = (True,) if name == "destination_current" else None
        return types.FunctionType(code, vars(t), name, defaults, cells)

    def _admitted(self, source=None, destination=None, **data):
        """A genuinely ADMITTED in-memory transition (the private factory
        admission seals its callbacks at issuance)."""
        value = self._transition(
            source or self._issued("source_current"),
            destination or self._issued("destination_current"),
        )
        for name, item in data.items():
            object.__setattr__(value, name, item)
        t._register_factory_transition(
            value,
            tuple(
                object.__getattribute__(value, name) for name in t._TRANSITION_FIELDS
            ),
            (),
        )
        self.addCleanup(t._retire_factory_transition, value)
        return value

    def test_callback_authority_is_the_issued_code(self):
        data = t.transition_equivalence_data(self._admitted())
        self.assertEqual(set(data), set(t.TRANSITION_DATA_FIELDS))
        for source, destination in (
            (lambda: None, None),
            (None, print),
        ):
            with self.assertRaises(ProjectLayoutPlanError):
                self._admitted(source, destination)  # issuance refuses
        # The other slot's issued code is admitted as a factory function but
        # is not that slot's authority.
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(
                self._admitted(None, self._issued("source_current"))
            )

    def test_replaced_code_object_refuses(self):
        """Control: a same-free-vars code.replace(co_name='forged') (or an
        equal copy) installed after issuance is refused."""
        for replace in ({"co_name": "forged"}, {}):
            value = self._admitted()
            callback = value._source_guard
            callback.__code__ = callback.__code__.replace(**replace)
            with self.assertRaises(ProjectLayoutPlanError):
                t.transition_equivalence_data(value)

    def test_changed_destination_defaults_refuse(self):
        """Codex counter (1): destination_guard.__defaults__ (True,) ->
        (False,) changes the default producer_current behaviour."""
        value = self._admitted()
        self.assertEqual(value._destination_guard.__defaults__, (True,))
        t.transition_equivalence_data(value)
        value._destination_guard.__defaults__ = (False,)
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(value)
        with self.assertRaises(ProjectLayoutPlanError):
            t.require_original_component_transition(value)  # admission too

    def test_kwdefaults_change_refuses(self):
        value = self._admitted()
        value._source_guard.__kwdefaults__ = {"x": 1}
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(value)

    def test_replaced_closure_cell_contents_refuse(self):
        """Codex counter (2): the source guard's bound source_owners_current
        replaced by ``lambda: None``; also a nested factory closure's own
        cell, and an in-place change of a bound mutable value."""
        owners = self._issued("source_owners_current")
        source = self._issued(
            "source_current",
            {"source_owners_current": owners, "expected_nodes": {"a": 1}},
        )
        value = self._admitted(source)
        t.transition_equivalence_data(value)
        index = source.__code__.co_freevars.index("source_owners_current")
        original = source.__closure__[index].cell_contents
        source.__closure__[index].cell_contents = lambda: None
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(value)
        source.__closure__[index].cell_contents = original
        t.transition_equivalence_data(value)  # restored: authority again
        self.assertTrue(owners.__closure__)
        inner = owners.__closure__[0]
        kept = inner.cell_contents
        inner.cell_contents = object()
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(value)
        inner.cell_contents = kept
        nodes = source.__closure__[
            source.__code__.co_freevars.index("expected_nodes")
        ].cell_contents
        nodes.clear()  # same identity, different value
        t.require_original_component_transition(value)  # identities only
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(value)  # full seal proof refuses

    def test_in_place_mutable_container_changes_refuse(self):
        """Codex: mutate a CAPTURED container's contents (not the cell).
        Admission identities still hold; the full seal proof refuses; the
        restored value is accepted again."""
        free = self._code("source_current").co_freevars
        containers = {
            name: value
            for name, value in (
                ("expected_nodes", {"a": {"identity": "x"}}),
                ("local_coordination", {".component.lock.write.lock"}),
                ("coordination", [1, 2]),
            )
            if name in free
        }
        self.assertTrue(containers, "the source guard binds mutable containers")
        source = self._issued("source_current", containers)
        value = self._admitted(source)
        t.transition_equivalence_data(value)
        for name, item in containers.items():
            if type(item) is dict:
                change, restore = (
                    (lambda d=item: d.update(z=1)),
                    (lambda d=item: d.pop("z")),
                )
            elif type(item) is set:
                change, restore = (
                    (lambda s=item: s.add("z")),
                    (lambda s=item: s.discard("z")),
                )
            else:
                change, restore = (lambda v=item: v.append(3)), (lambda v=item: v.pop())
            change()
            t.require_original_component_transition(value)  # identities hold
            with self.assertRaises(ProjectLayoutPlanError, msg=name):
                t.transition_equivalence_data(value)
            restore()
            t.transition_equivalence_data(value)

    def test_unadmitted_transition_still_refuses(self):
        value = self._transition(
            self._issued("source_current"), self._issued("destination_current")
        )
        with self.assertRaises(ProjectLayoutPlanError):
            t.transition_equivalence_data(value)

    def test_changed_data_compares_unequal(self):
        """Same root, changed input: any DATA field difference is unequal."""
        from literate_ai.adapters import project_layout_catalog_continuation as c

        first = t.transition_equivalence_data(self._admitted())
        changed = t.transition_equivalence_data(
            self._admitted(records={"c/a/component.lock.json": "x"})
        )
        self.assertNotEqual(ledger.canonical(first), ledger.canonical(changed))
        values = [f"v{i}" for i in range(len(c.SELECTION_DATA_FIELDS))]
        base = c.selection_equivalence_data(c.CatalogContinuationSelection(*values))
        for index in range(len(values)):
            other = list(values)
            other[index] = "changed"
            self.assertNotEqual(
                ledger.canonical(base),
                ledger.canonical(
                    c.selection_equivalence_data(c.CatalogContinuationSelection(*other))
                ),
            )

    def test_selection_data_without_endpoints(self):
        from literate_ai.adapters import project_layout_catalog_continuation as c

        selection = c.CatalogContinuationSelection(
            *(f"v{i}" for i in range(len(c.SELECTION_DATA_FIELDS)))
        )
        data = c.selection_equivalence_data(selection)
        self.assertEqual(list(data["selection"]), list(c.SELECTION_DATA_FIELDS))
        self.assertEqual(data["component_endpoints"], [])
        with self.assertRaises(ProjectLayoutPlanError):
            c.selection_equivalence_data(types.SimpleNamespace())


class GateTests(unittest.TestCase):
    def test_catalog_gate_stays_closed(self):
        self.assertIs(catalog_predecessor.CATALOG_OBSERVATION_PROVEN, False)


if __name__ == "__main__":
    unittest.main()

"""S6 steps 9-10: P_fw issue and its normalize_declared closure (PROJECT-LAYOUT-001).

Fixture: CURRENT-source ``LEGACY_ROOT_FIXTURE`` real owner round-trips with the
modelled initialization origin (Git and no-Git). NOT the published 1.3.1
fixtures, NOT native-platform qualification.

P_fw is issued from the framework owner's REAL prospective selection planned
against P_meta. After the REAL metadata apply and the REAL native framework
apply (fresh native read under L1 with the metadata journal's lock custody and,
without Git, its journal admission), the live capture of every coordinate the
chain produces, normalized ONLY by the two owners' journal declarations, must
equal the bound prospective view; the contents and the whole layout
observation inventory (every header) must be equal once the declared owner
journal/lock rows are exempted, and nothing else may differ.
"""

from __future__ import annotations

import errno
import os
import shutil
import subprocess
import unittest
from unittest.mock import patch

from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_framework_ingress import (
    close_observed_framework_selection,
    observe_existing_framework_authority,
    read_existing_framework_authority,
)
from literate_ai.adapters.project_layout_framework_predecessor import (
    chain_declarations,
    framework_predecessor,
)
from literate_ai.adapters.project_layout_framework_transaction import (
    apply_framework_authority,
    journal_path,
)
from literate_ai.adapters.project_layout_migration import (
    _load_journal,
    apply_legacy_layout_migration,
    layout_coordination,
)
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
)
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    _capture,
    observe_project_layout,
)
from literate_ai.adapters.project_layout_update_envelope import publish_envelope
from literate_ai.contracts import canonical_identity
from literate_ai.projects import ProjectConfigurationStore
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    commit,
    modeled_origin,
)

_ACL_SOURCE = "docs/architecture/skills.md"


def _without(inventory, exempt):
    result = dict(inventory)
    for key in ("members", "topology", "blockers"):
        result[key] = [row for row in inventory[key] if row["path"] not in exempt]
    # Only the applied custody record is removed; the canonical inventory
    # identity is RECOMPUTED by the same producer over what remains (no
    # derived-identity waiver).
    result.pop("owner_lock_custody", None)
    result.pop("plan_identity")
    result["plan_identity"] = canonical_identity(result).uri
    return result


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FrameworkPredecessorClosureTests(LegacyFixture):
    def origin(self):
        return modeled_origin()

    def chain(self, *, git):
        if git:
            commit(self.root)
        meta, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        with self.origin():
            public, selection = observe_existing_framework_authority(
                observe_project_layout(self.root, predecessor=meta)
            )
            self.addCleanup(close_observed_framework_selection, selection)
            self.assertTrue(public["applicable"])
            # Issuance re-proves the selection (and any Component transition)
            # under the SAME running initializer origin.
            value = framework_predecessor(public, selection)
        self.assertIs(value.previous, meta)
        return meta, plan, value

    def apply_chain(self, plan, *, git):
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        coordination = layout_coordination(self.root)
        options = {}
        if not git:
            publish_envelope(
                coordination,
                {
                    "pending_qualification": [],
                    "project": str(self.root),
                    "update_plan_identity": "sha256:" + "0" * 64,
                    "steps": [
                        {"owner": "metadata", "plan_identity": plan["plan_identity"]}
                    ],
                },
            )
            options["metadata_journal"] = plan["plan_identity"]
        journal, intent = _load_journal(coordination, plan["plan_identity"])
        options["lock_custody"] = journal
        with self.origin(), ProjectConfigurationStore.layout_lock(self.root):
            live, selection = read_existing_framework_authority(self.root, **options)
            self.addCleanup(close_observed_framework_selection, selection)
            result = apply_framework_authority(
                selection, live["plan_identity"], **options
            )
        self.assertTrue(result["applied"])
        return journal, intent, live

    def closure(self, *, git):
        meta, plan, value = self.chain(git=git)
        scopes = tuple(sorted({*value.created, *meta.created}))
        # P_fw's currentness re-proves its selection, including the running
        # initializer origin the fixture models.
        with self.origin():
            prospective = observe_project_layout(self.root, predecessor=value)
            bound, bound_contents = _capture(
                self.root, selected_scopes=scopes, predecessor=value
            )
        journal, intent, live = self.apply_chain(plan, git=git)
        declared = chain_declarations(self.root, intent, live["plan_identity"])
        declared.update(predecessor.metadata_lock_declarations(self.root, journal))
        after, after_contents = _capture(self.root, selected_scopes=scopes)
        return {
            "value": value,
            "prospective": prospective,
            "bound": bound,
            "bound_contents": bound_contents,
            "after": after,
            "after_contents": after_contents,
            "declared": declared,
            "journal": journal,
            "intent": intent,
            "live": live,
            # The EXACT original selected scopes (P_fw + P_meta creations).
            "scopes": scopes,
        }

    def check(self, run):
        declared = run["declared"]
        self.assertEqual(
            predecessor.normalize_declared(run["after"], run["bound"], declared),
            predecessor.normalize_bound(run["bound"], declared),
        )
        exempt = {
            path
            for path, row in declared.items()
            if row["kind"] in {"owner-journal", "owner-lock"}
        }
        # Exempt rows are exactly the framework owner's journal (by its intent)
        # and the metadata owner's custody-recorded locks; never anything else.
        framework_journal = (
            journal_path(self.root, run["live"]["plan_identity"])
            .relative_to(self.root)
            .as_posix()
        )
        for path in exempt:
            if declared[path]["kind"] == "owner-journal":
                self.assertTrue(
                    path == framework_journal
                    or path.startswith(framework_journal + "/"),
                    path,
                )
        self.assertEqual(
            {k: v for k, v in run["after_contents"].items() if k not in exempt},
            dict(run["bound_contents"]),
        )
        live = observe_project_layout(self.root, lock_custody=run["journal"])
        self.assertEqual(
            _without(run["prospective"].inventory, exempt),
            _without(live.inventory, exempt),
        )
        self.assertEqual(
            {row["path"] for row in live.inventory["members"]}
            - {row["path"] for row in run["prospective"].inventory["members"]}
            - exempt,
            set(),
        )

    def test_pfw_closure_without_git(self):
        self.check(self.closure(git=False))

    def test_pfw_closure_in_git(self):
        self.check(self.closure(git=True))

    def test_undeclared_journal_member_differs(self):
        run = self.closure(git=True)
        framework_journal = journal_path(self.root, run["live"]["plan_identity"])
        (framework_journal / "after" / "stray").write_bytes(b"not the owner's\n")
        after, _contents = _capture(self.root, selected_scopes=run["scopes"])
        normalized = predecessor.normalize_declared(
            after, run["bound"], run["declared"]
        )
        stray = (
            (framework_journal / "after" / "stray").relative_to(self.root).as_posix()
        )
        self.assertIn(stray, normalized)
        self.assertNotEqual(
            normalized, predecessor.normalize_bound(run["bound"], run["declared"])
        )

    def test_substituted_journal_preimage_refuses(self):
        run = self.closure(git=True)
        framework_journal = journal_path(self.root, run["live"]["plan_identity"])
        slot = sorted((framework_journal / "before").iterdir())[0]
        data, original = slot.read_bytes(), slot.stat()
        # Keep the original node ALIVE elsewhere so its inode number cannot be
        # reused: the substitute is provably a DIFFERENT native node with the
        # same bytes and mode.
        os.rename(slot, self.root.parent / "original-preimage")
        descriptor = os.open(slot, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, data)
            os.fchmod(descriptor, original.st_mode & 0o7777)
        finally:
            os.close(descriptor)
        substitute = slot.stat()
        self.assertNotEqual(
            (substitute.st_dev, substitute.st_ino), (original.st_dev, original.st_ino)
        )
        self.assertEqual(substitute.st_mode, original.st_mode)
        after, _contents = _capture(self.root, selected_scopes=run["scopes"])
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            predecessor.normalize_declared(after, run["bound"], run["declared"])
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")

    def test_same_bytes_control_file_substitution_refuses(self):
        # Codex counter (codex-project-layout-pfw-e525-custody-replay.json): a
        # same-bytes, same-policy substitute of the ``placed`` marker or the
        # intent document is ANOTHER native node and refuses; the owner's
        # creation witnesses bind them, never bytes/security alone.
        run = self.closure(git=True)
        framework_journal = journal_path(self.root, run["live"]["plan_identity"])
        for name in ("placed", "intent.json"):
            control = framework_journal / name
            data, original = control.read_bytes(), control.stat()
            aside = self.root.parent / ("original-" + name)
            os.rename(control, aside)  # keep the original node alive
            descriptor = os.open(control, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(descriptor, data)
            finally:
                os.close(descriptor)
            substitute = control.stat()
            self.assertNotEqual(substitute.st_ino, original.st_ino)
            self.assertEqual(
                native_security_identity(control), native_security_identity(aside)
            )
            after, _contents = _capture(self.root, selected_scopes=run["scopes"])
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                predecessor.normalize_declared(after, run["bound"], run["declared"])
            self.assertEqual(raised.exception.code, "project.layout.foreign_state")
            with self.assertRaises(ProjectLayoutPlanError):
                declared = chain_declarations(
                    self.root, run["intent"], run["live"]["plan_identity"]
                )
                predecessor.normalize_declared(after, run["bound"], declared)
            os.rename(control, self.root.parent / ("substitute-" + name))
            os.rename(aside, control)
        # Both originals restored by node: the closure holds again.
        self.check(run)

    def test_changed_journal_preimage_security_refuses(self):
        # Codex counter (codex-project-layout-pfw-journal-security-counter.json):
        # chmod of a retained preimage, node and bytes unchanged, is a custody
        # change and refuses; it is never dropped from the closure.
        run = self.closure(git=True)
        framework_journal = journal_path(self.root, run["live"]["plan_identity"])
        slot = sorted((framework_journal / "before").iterdir())[0]
        self.assertEqual(slot.stat().st_mode & 0o7777, 0o644)
        os.chmod(slot, 0o604)
        declared = chain_declarations(
            self.root, run["intent"], run["live"]["plan_identity"]
        )
        declared.update(
            predecessor.metadata_lock_declarations(self.root, run["journal"])
        )
        after, _contents = _capture(self.root, selected_scopes=run["scopes"])
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            predecessor.normalize_declared(after, run["bound"], declared)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")

    def test_native_selection_issues_no_pfw(self):
        # A fresh NATIVE selection (after the real metadata apply) has no
        # predecessor: it applies, it never issues P_fw.
        commit(self.root)
        _meta, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        journal, _intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        with self.origin():
            public, selection = read_existing_framework_authority(
                self.root, lock_custody=journal
            )
        self.addCleanup(close_observed_framework_selection, selection)
        self.assertTrue(public["applicable"])
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            framework_predecessor(public, selection)
        self.assertEqual(raised.exception.code, "project.layout.predecessor_invalid")

    def test_forged_public_plan_issues_no_pfw(self):
        commit(self.root)
        meta, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        with self.origin():
            public, selection = observe_existing_framework_authority(
                observe_project_layout(self.root, predecessor=meta)
            )
        self.addCleanup(close_observed_framework_selection, selection)
        forged = {**public, "plan_identity": "sha256:" + "1" * 64}
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            framework_predecessor(forged, selection)
        self.assertEqual(raised.exception.code, "project.layout.predecessor_invalid")


@unittest.skipUnless(os.name == "posix", "converted owner fixture")
class FrameworkComponentCoordinationClosureTests(FrameworkPredecessorClosureTests):
    """P_fw with Component endpoints (CURRENT-source converted e2e fixture,
    recorded wrapper, Git; NOT published 1.3.1, NOT native-platform).

    The transaction stages each destination writer coordinate at apply and
    publishes it by rename; P_fw predicts it as a CREATED owner lock (one
    ``\\0`` byte, 0o600, the nearest bound parent's policy). The step-10
    closure must hold over P_fw.created, which includes those coordinates."""

    @classmethod
    def setUpClass(cls):
        import tempfile
        from pathlib import Path

        from tests.e2e import test_retained_harness_receipts as converted

        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        converted._legacy_project(cls.template)
        converted._adapter().initialize(
            cls.template,
            flavor_selectors=converted._selectors(cls.template),
            source_intelligence_provider="none",
            convert=True,
        )
        cls.converted_origin = converted._origin()

    def origin(self):
        from literate_ai.adapters import project_layout_framework_resources as res

        return patch.object(
            res, "_read_current_origin", return_value=self.converted_origin
        )

    def test_component_coordination_is_predicted_and_closes(self):
        run = self.closure(git=True)
        framework = run["live"]["plan_identity"]
        from literate_ai.adapters.project_layout_framework_transaction import (
            _decode,
        )

        _journal, framework_intent = _decode(self.root, framework)
        created = {
            path
            for path, row in framework_intent["coordination"].items()
            if not row["preexisting"]
        }
        self.assertTrue(created)
        self.assertLessEqual(created, set(run["value"].created))
        for path in created:
            self.assertEqual(run["value"].created[path]["mode"], 0o600)
            self.assertEqual(run["declared"][path]["kind"], "created")
        self.check(run)

    def test_substituted_component_coordination_refuses(self):
        run = self.closure(git=True)
        from literate_ai.adapters.project_layout_framework_transaction import (
            _decode,
        )

        _journal, framework_intent = _decode(self.root, run["live"]["plan_identity"])
        path = next(
            path
            for path, row in sorted(framework_intent["coordination"].items())
            if not row["preexisting"]
        )
        live = self.root / path
        aside = self.root.parent / "original-coordination"
        os.rename(live, aside)  # keep the original node alive: a NEW inode
        descriptor = os.open(live, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(descriptor, b"\0")
        finally:
            os.close(descriptor)
        after, _contents = _capture(self.root, selected_scopes=run["scopes"])
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            predecessor.normalize_declared(after, run["bound"], run["declared"])
        self.assertEqual(raised.exception.code, "project.layout.closure_changed")

    # The legacy-fixture counters run once in the base class.
    test_pfw_closure_without_git = None
    test_pfw_closure_in_git = None
    test_undeclared_journal_member_differs = None
    test_substituted_journal_preimage_refuses = None
    test_changed_journal_preimage_security_refuses = None
    test_native_selection_issues_no_pfw = None
    test_forged_public_plan_issues_no_pfw = None
    test_same_bytes_control_file_substitution_refuses = None


def _setfacl():
    return shutil.which("setfacl") is not None and hasattr(os, "setxattr")


@unittest.skipUnless(os.name == "posix" and _setfacl(), "POSIX ACL tools")
class FrameworkCopyAccessControlTests(FrameworkPredecessorClosureTests):
    """Codex counter (codex-project-layout-framework-copy-acl-counter.json):
    a named-user ACL on a framework-placed document must survive the REAL
    framework apply (the staged fresh copy), and P_fw's security equality
    holds without any waiver. Real ``setfacl`` on the local POSIX filesystem;
    not native-platform matrix qualification."""

    def setUp(self):
        super().setUp()
        source = self.root / _ACL_SOURCE
        subprocess.run(
            ["setfacl", "-m", "u:65534:r--", str(source)],
            check=True,
            capture_output=True,
        )
        self.before = native_security_identity(source)
        if self.before["acl"].get("system.posix_acl_access") is None:
            self.skipTest("filesystem does not keep POSIX access ACLs")

    def test_acl_survives_the_framework_copy_and_closure(self):
        run = self.closure(git=True)
        destination = "litai/" + _ACL_SOURCE
        self.assertIn(destination, run["value"].created)
        self.assertEqual(native_security_identity(self.root / destination), self.before)
        self.check(run)

    def test_unpreservable_acl_refuses_before_publication(self):
        _meta, plan, _value = self.chain(git=True)
        destination = self.root / "litai" / _ACL_SOURCE

        def unsupported(*args, **kwargs):
            raise OSError(errno.ENOTSUP, "xattrs unsupported")

        with patch.object(os, "setxattr", unsupported):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply_chain(plan, git=True)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_transaction_conflict"
        )
        self.assertFalse(os.path.lexists(destination))
        self.assertEqual(native_security_identity(self.root / _ACL_SOURCE), self.before)

    # The two inherited closure journeys also run with the ACL present; the
    # remaining counters are ACL-independent and run once in the base class.
    test_undeclared_journal_member_differs = None
    test_substituted_journal_preimage_refuses = None
    test_changed_journal_preimage_security_refuses = None
    test_native_selection_issues_no_pfw = None
    test_forged_public_plan_issues_no_pfw = None
    test_same_bytes_control_file_substitution_refuses = None


if __name__ == "__main__":
    unittest.main()

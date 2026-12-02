"""Core-16: the exact compensation census of the registered core chain.

Reproduces content-5's p-le6-core with NO content step: the REGISTERED core
owners (metadata, catalog, framework, finalization, output/config) through
the composer's envelope, a failure injected after output/config. The
compensated tree must equal the original census EXACTLY (mode, inode, bytes,
owner, group and ACL of every path) apart from:

- the retained journals and envelope the result lists (each absent before);
- the coordination endpoints THIS envelope created, each listed EXACTLY by
  path in ``retained_coordination`` with its creating witness, its native
  node and its security (never a prefix: their parents and children are
  checked like any other path).

The pre-existing ``.literate/repository-lineage.lock`` must come back as its
ORIGINAL node (same inode and security), not a same-bytes replacement.

Evidence: CURRENT-source fixture with the modeled framework resource origin;
NOT published 1.3.1; NOT native Windows/Darwin.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_migration import (
    ROOT_COORDINATION,
    recover_legacy_layout_migration,
)
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    modeled_origin,
)

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}
_LINEAGE_LOCK = ".literate/repository-lineage.lock"


def secure_census(root: Path) -> dict:
    """Every path: (mode, inode, bytes, native security incl. uid/gid/ACL)."""
    result = {}
    for directory, names, files in os.walk(root):
        for name in (*names, *files):
            path = Path(directory) / name
            value = path.lstat()
            result[path.relative_to(root).as_posix()] = (
                value.st_mode,
                value.st_ino,
                path.read_bytes() if path.is_file() and not path.is_symlink() else None,
                None if path.is_symlink() else native_security_identity(path),
            )
    return result


def own_retained_envelope(root: Path, result: dict) -> tuple[str, dict]:
    """EXACTLY this decoded result's own retained compensated envelope.

    ``result.retained`` may also list EARLIER compensated envelopes (a
    resumed PARTIAL that compensated again); each candidate is decoded
    (``require_retired_compensated``) and only the one whose record identity,
    update plan identity, compensated state and recorded native node equal
    THIS result and the live directory is selected. Earlier ones stay
    ordinary before-census state. Exactly one must match."""
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_migration import layout_coordination
    from literate_ai.adapters.project_layout_update_envelope import (
        COMPENSATED_PREFIX,
        require_retired_compensated,
    )

    coordination = layout_coordination(root)
    matches = []
    for entry in result.get("retained") or ():
        name = Path(entry).name
        if Path(entry).parent != coordination.container or not name.startswith(
            COMPENSATED_PREFIX
        ):
            continue
        envelope = require_retired_compensated(coordination, root, name)
        if (
            envelope["identity"] == result.get("envelope_identity")
            and envelope["update_plan_identity"] == result.get("update_plan_identity")
            and envelope["state"] == "compensated"
            and envelope.get("node")
            == list(directory_node(coordination.container / name))
        ):
            matches.append((name, envelope))
    if len(matches) != 1:
        raise AssertionError(
            f"exactly one retained envelope must be this update's: {matches}"
        )
    return matches[0]


def require_own_retained_journal(root: Path, result: dict, relative: str) -> None:
    """Admit ONE newly retained coordination entry only as this envelope's own.

    - It is a direct child of the project's ACTUAL coordination container
      (``layout_coordination(root).container``; ``.git`` for a Git toplevel,
      ROOT_COORDINATION otherwise).
    - ``compensated-update-<inode>``: decoded by the envelope owner's decoder
      (``require_retired_compensated``: canonical identity, compensated
      marker, inode named), AND its record identity, update plan identity and
      recorded native node equal THIS result's envelope and the live
      directory.
    - the metadata owner's rolled-back journal (``rolled_back(<inode>)`` for
      this scope): its inode is its name, ``_load_journal`` decodes it at the
      metadata plan identity THIS envelope bound, it binds this project and
      carries the rolled-back marker.
    - anything else (e.g. ``update-stage-*``) is NOT exempted.

    Raises AssertionError (or the owner's typed error) otherwise.
    """
    from literate_ai.adapters.project_layout_migration import (
        _file,
        _load_journal,
        layout_coordination,
    )

    coordination = layout_coordination(root)
    container = os.path.relpath(coordination.container, root).replace(os.sep, "/")
    path = root / relative
    if Path(relative).parent.as_posix() != container or not path.is_dir():
        raise AssertionError(f"not inside the coordination container: {relative}")
    name = path.name
    own, envelope = own_retained_envelope(root, result)
    if name == own:
        return
    if name != coordination.rolled_back(path.lstat().st_ino).name:
        raise AssertionError(f"not this owner's retained journal: {relative}")
    identities = [
        step["plan_identity"]
        for step in envelope["steps"]
        if step["owner"] == "metadata"
    ]
    if len(identities) != 1:
        raise AssertionError("the envelope binds no single metadata step")
    _, intent = _load_journal(coordination, identities[0], path)
    if (
        intent["plan"]["project"] != str(root)
        or _file(path / "rolled-back")[1] != b"rolled back\n"
    ):
        raise AssertionError(f"rolled-back journal does not bind this project: {name}")


def require_successor_residue(root: Path, result: dict) -> list[str]:
    """Recompute the PARTIAL successor residue with the canonical decoders,
    for exactly the successor steps the result's OWN retained envelope binds
    (decoded by ``require_own_retained_journal`` first)."""
    from literate_ai.adapters.project_layout_migration import (
        _successor_residue,
    )
    from literate_ai.adapters.project_layout_output_owner import (
        admit_output_config_residue,
    )

    _name, envelope = own_retained_envelope(root, result)
    journals = tuple(
        (step["owner"], step["plan_identity"])
        for step in envelope["steps"]
        if step["owner"] != "metadata"
    )
    base = root / "litai"
    admitted = _successor_residue(root, base, journals) | set(
        admit_output_config_residue(root, base)
    )
    # int7: residue of EARLIER compensated attempts, bound in this envelope
    # at creation, is pre-existing state (compared exactly), never this
    # envelope's own.
    prior = set(envelope.get("preserved_residue", ()))
    # Bound to the EXACT prior paths decoded at creation: every one must still
    # be admitted by the canonical decoders (never a waiver for anything else).
    missing = prior - {"litai/" + name for name in admitted}
    if missing:
        raise AssertionError(f"prior residue no longer decodes: {sorted(missing)}")
    return sorted("litai/" + name for name in admitted if "litai/" + name not in prior)


def census_delta(case, root: Path, before: dict, result: dict) -> list[str]:
    """Paths that differ from ``before`` outside the REPORTED retained set
    (the exact-census contract; spec for content's helper, see the log).

    1. Every ``retained_coordination`` row is checked, then exempted for its
       EXACT path only (``recursive`` is False): absent from ``before``; the
       live path IS the row's node (dev, inode, permission bits), kind and
       security; its ``witness`` record exists; a directory row's live
       members equal its ``members`` (each member is itself a reported row or
       a reported retained journal, so nothing inside is hidden).
    2. A ``retained`` journal/envelope ABSENT from ``before`` is exempted with
       its subtree (its owner decoders vouch for it); it must be a directory
       directly inside the coordination container. One present before is
       compared like any other path.
    3. Everything else must equal ``before`` exactly (mode, inode, bytes,
       uid, gid, ACL).
    """
    after = secure_census(root)
    exact = set()
    for row in result.get("retained_coordination") or []:
        path = row["path"]
        case.assertNotIn(path, before, f"a pre-existing path was reported: {path}")
        case.assertNotIn(str(root / path), result["retained"], "never a prefix")
        value = (root / path).lstat()
        case.assertEqual(
            [value.st_dev, value.st_ino, value.st_mode & 0o7777], row["node"], path
        )
        case.assertEqual(native_security_identity(root / path), row["security"])
        case.assertTrue(row["witness"] and os.path.isfile(row["witness"]), row)
        if row["kind"] == "directory":
            case.assertIs(row["recursive"], False)
            case.assertEqual(sorted(os.listdir(root / path)), row["members"], path)
        exact.add(path)
    subtrees = set()
    for entry in result["retained"]:
        relative = os.path.relpath(entry, root).replace(os.sep, "/")
        if relative in before:
            continue
        # Exactly inside the project's ACTUAL coordination container
        # (``.git/...`` for a Git toplevel, ROOT_COORDINATION without Git),
        # AND decoded by its owner as THIS envelope's own retained journal at
        # its recorded native node (never a name/prefix waiver: a foreign
        # ``compensated-update-*`` or ``rolled-back-*`` is refused).
        require_own_retained_journal(root, result, relative)
        subtrees.add(relative)
    # PARTIAL compensation: the compensated successors' own retained
    # journals inside the PRESERVED ``litai/`` are reported EXACTLY (path by
    # path) and must equal what the canonical successor residue decoders
    # admit for the successor steps THIS envelope bound; each is new. Exact
    # paths only (never a prefix); anything else stays in the comparison.
    residue = list(result.get("retained_residue") or [])
    if residue:
        case.assertEqual(residue, require_successor_residue(root, result), residue)
        for path in residue:
            case.assertNotIn(path, before, f"pre-existing residue reported: {path}")
            exact.add(path)
    for row in result.get("retained_coordination") or []:
        for name in row.get("members", ()):
            member = f"{row['path']}/{name}"
            case.assertTrue(member in exact or member in subtrees, member)

    def outside(census: dict) -> dict:
        return {
            key: value
            for key, value in census.items()
            if key not in exact
            and not any(key == s or key.startswith(s + "/") for s in subtrees)
        }

    old, new = outside(before), outside(after)
    return sorted(key for key in set(old) | set(new) if old.get(key) != new.get(key))


def assert_compensated_exactly(case, root: Path, before: dict, result: dict) -> None:
    case.assertEqual(
        census_delta(case, root, before, result),
        [],
        "census differences outside the reported retained set",
    )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CoreCompensationCensusTests(LegacyFixture):
    def setUp(self):
        super().setUp()
        modeled = modeled_origin()
        modeled.__enter__()
        self.addCleanup(modeled.__exit__, None, None, None)
        registered = composer.default_steps()
        self.assertEqual(
            [step.name for step in registered],
            [
                "metadata",
                "catalog",
                "framework",
                "renewal",
                "finalization",
                "output/config",
                "content",
                "source intelligence",
            ],
        )
        # Every REGISTERED owner, in the registered order (renewal, content
        # and source intelligence included). The content owner is the registered one,
        # bound
        # to the fixture's initializing origin exactly as content's own
        # journeys bind it (its default provider reads the installed origin).
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_content import _origin

        origin = _origin(self.root)
        self.steps = tuple(
            content_step(origin_provider=lambda: origin)
            if step.name == "content"
            else step
            for step in registered
        )

    def plan(self):
        plan = composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        return plan

    def apply(self, plan, after_step):
        return composer.apply_update_layout(
            self.root,
            plan["update_plan_identity"],
            _DECISIONS,
            steps=self.steps,
            audit=lambda *_a, **_k: (),
            after_step=after_step,
        )

    def lifecycle(self) -> str:
        digest = hashlib.sha256(str(self.root).encode("utf-8")).hexdigest()
        return f".litai-locks/{digest}"

    def test_failure_after_output_config_compensates_to_the_exact_census(self):
        lineage = self.root / _LINEAGE_LOCK
        self.assertTrue(lineage.is_file(), "the fixture pre-creates the lineage lock")
        original = lineage.lstat()
        original_security = native_security_identity(lineage)
        plan = self.plan()
        before = secure_census(self.root)

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected after the last core owner")

        result = self.apply(plan, boom)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            [(row["owner"], row["status"]) for row in result["compensation"]],
            # The REVERSE of all eight registered owners: source intelligence
            # and content never applied (failure after output/config); renewal and
            # finalization wrote nothing on this non-RENEW fixture.
            [
                ("source intelligence", "refused_before_write"),
                ("content", "refused_before_write"),
                ("output/config", "compensated"),
                ("finalization", "refused_before_write"),
                ("renewal", "refused_before_write"),
                ("framework", "compensated"),
                ("catalog", "refused_before_write"),
                ("metadata", "compensated"),
            ],
        )
        # The ORIGINAL lineage-lock node is back: inode, bytes and security.
        restored = lineage.lstat()
        self.assertEqual(
            (restored.st_dev, restored.st_ino, restored.st_mode),
            (original.st_dev, original.st_ino, original.st_mode),
        )
        self.assertEqual(native_security_identity(lineage), original_security)
        # The created coordinates, listed EXACTLY, each with its witness.
        lifecycle = self.lifecycle()
        rows = {row["path"]: row for row in result["retained_coordination"]}
        self.assertEqual(
            {path: row["owner"] for path, row in rows.items()},
            {
                ".litai-locks": "composer",
                lifecycle: "composer",
                lifecycle + "/lifecycle.lock": "composer",
                ROOT_COORDINATION: "composer",
                ".literate.project.json.write.lock": "metadata",
                ".literate/conversion-authority.lock": "metadata",
            },
        )
        self.assertEqual(rows[".litai-locks"]["members"], [lifecycle.split("/")[1]])
        self.assertEqual(rows[lifecycle]["members"], ["lifecycle.lock"])
        for path, row in rows.items():
            security = row["security"]
            self.assertEqual(
                (security["uid"], security["gid"]), (os.getuid(), os.getgid())
            )
            self.assertEqual(security["mode"], row["node"][2])
            self.assertIn("acl", security)
            witness = json.loads(Path(row["witness"]).read_bytes())
            if row["owner"] == "composer":
                self.assertEqual(
                    witness["created_coordination"][path]["node"], row["node"]
                )
            else:
                self.assertEqual(witness["rows"][path]["node"], row["node"])
        self.assertNotIn(_LINEAGE_LOCK, rows)
        assert_compensated_exactly(self, self.root, before, result)
        self.forged_rows_refuse(result)

    def forged_rows_refuse(self, result):
        """Counter (Codex finding 3): the envelope decoder admits ONLY the
        composer's closed creatable roles with the native security schema."""
        import copy

        from literate_ai.adapters.project_layout_migration import layout_coordination
        from literate_ai.adapters.project_layout_update_envelope import (
            require_retired_compensated,
        )
        from literate_ai.contracts import canonical_identity, canonical_json_bytes

        coordination = layout_coordination(self.root)
        (name,) = [
            n
            for n in os.listdir(coordination.container)
            if n.startswith("compensated-update-")
        ]
        source = coordination.container / name
        good = json.loads((source / "envelope.json").read_bytes())
        rows = good["created_coordination"]
        lock = next(k for k in rows if k.endswith("lifecycle.lock"))
        forged = {
            "application path": {**rows, "src/main.py": rows[lock]},
            "other project digest": {
                **rows,
                ".litai-locks/" + "0" * 64 + "/lifecycle.lock": rows[lock],
            },
            "wrong kind": {**rows, lock: {**rows[lock], "kind": "directory"}},
            "extra security field": {
                **rows,
                lock: {**rows[lock], "security": {**rows[lock]["security"], "x": 1}},
            },
            "security mode differs": {
                **rows,
                lock: {
                    **rows[lock],
                    "security": {**rows[lock]["security"], "mode": 0o644},
                },
            },
            "extra row field": {**rows, lock: {**rows[lock], "owner": "composer"}},
        }
        # Positive control first: an UNFORGED copy decodes, so each refusal
        # below is caused by its forged row (not by the copy).
        for label, created in {"control": rows, **forged}.items():
            with self.subTest(label):
                value = copy.deepcopy(good)
                value.pop("identity")
                value["created_coordination"] = created
                value["identity"] = canonical_identity(value).uri
                stage = coordination.container / "forge"
                shutil.copytree(source, stage)
                (stage / "envelope.json").write_bytes(
                    canonical_json_bytes(value) + b"\n"
                )
                (stage / "compensated").write_bytes((value["identity"] + "\n").encode())
                target = (
                    coordination.container / f"compensated-update-{stage.stat().st_ino}"
                )
                stage.rename(target)
                try:
                    if label == "control":
                        require_retired_compensated(
                            coordination, self.root, target.name
                        )
                        continue
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        require_retired_compensated(
                            coordination, self.root, target.name
                        )
                    self.assertEqual(
                        raised.exception.code, "project.layout.recovery_conflict"
                    )
                finally:
                    shutil.rmtree(target)
        # The unforged record still decodes (the counter tests the roles).
        require_retired_compensated(coordination, self.root, name)

    def test_occupied_lock_coordinate_refuses_and_keeps_the_retired_original(self):
        """Counter: a foreign node at the retired coordinate is never replaced
        or adopted; compensation stops typed with the original retained."""
        lineage = self.root / _LINEAGE_LOCK
        inode = lineage.lstat().st_ino
        plan = self.plan()

        def substitute(owner):
            if owner == "output/config":
                self.assertFalse(os.path.lexists(lineage))  # retired by its owner
                lineage.write_bytes(b"foreign")
                raise ValueError("injected after a foreign substitution")

        result = self.apply(plan, substitute)
        self.assertEqual(result["status"], "recovery_required", result)
        self.assertEqual(
            # Reverse order: source intelligence and content never applied; then the
            # output/config owner's typed refusal.
            result["compensation"][:3],
            [
                {"owner": "source intelligence", "status": "refused_before_write"},
                {"owner": "content", "status": "refused_before_write"},
                {
                    "owner": "output/config",
                    "status": "recovery_required",
                    "error": "project.layout.recovery_conflict",
                },
            ],
        )
        self.assertEqual(lineage.read_bytes(), b"foreign")
        kept = [
            path
            for path in (self.root / "litai/.literate").rglob(
                "*repository-lineage.lock"
            )
            if path.lstat().st_ino == inode
        ]
        self.assertEqual(len(kept), 1, "the original stays in the owner journal")

    def test_foreign_member_in_a_created_directory_stays_visible(self):
        """Counter (Codex finding 1): a retained directory never hides its
        contents; with a foreign member it is not reported at all."""
        plan = self.plan()
        before = secure_census(self.root)
        foreign = self.root / self.lifecycle() / "foreign.note"

        def boom(owner):
            if owner == "output/config":
                foreign.write_bytes(b"not the composer's")
                raise ValueError("injected after a foreign member appeared")

        result = self.apply(plan, boom)
        self.assertEqual(result["status"], "compensated", result)
        rows = {row["path"] for row in result["retained_coordination"]}
        self.assertNotIn(self.lifecycle(), rows)
        self.assertNotIn(".litai-locks", rows)  # its member is unreported
        self.assertIn(self.lifecycle() + "/lifecycle.lock", rows)
        delta = census_delta(self, self.root, before, result)
        self.assertIn(self.lifecycle() + "/foreign.note", delta)
        self.assertEqual(foreign.read_bytes(), b"not the composer's")

    def test_preexisting_lifecycle_coordinate_is_never_reported(self):
        """Counter (Codex finding 2/3): a coordinate the update did not create
        has no creating witness, is not reported, and is left exactly."""
        from literate_ai.adapters.lifecycle_lock import (
            hold_lifecycle_lock_coordinate,
        )

        with hold_lifecycle_lock_coordinate(
            self.root / self.lifecycle() / "lifecycle.lock", operation="test.prior"
        ):
            pass
        plan = self.plan()
        before = secure_census(self.root)
        self.assertIn(self.lifecycle() + "/lifecycle.lock", before)

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected")

        result = self.apply(plan, boom)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            sorted(row["path"] for row in result["retained_coordination"]),
            [
                ".literate-layout-migration",
                ".literate.project.json.write.lock",
                ".literate/conversion-authority.lock",
            ],
        )
        assert_compensated_exactly(self, self.root, before, result)

    def test_changed_security_of_a_retired_original_refuses_before_moving(self):
        """Counter (Codex finding 4): the bound access control is checked
        BEFORE the restoring move; a mismatch keeps the node where it is."""
        lineage = self.root / _LINEAGE_LOCK
        inode = lineage.lstat().st_ino
        plan = self.plan()

        def tamper(owner):
            if owner == "output/config":
                (record,) = (self.root / "litai/.literate").glob(
                    "output-config-*/retired-locks.json"
                )
                rows = json.loads(record.read_bytes())
                for row in rows:
                    if row["path"] == _LINEAGE_LOCK:
                        row["security"] = {**row["security"], "uid": os.getuid() + 1}
                record.write_bytes(json.dumps(rows).encode())
                raise ValueError("injected after a security change")

        result = self.apply(plan, tamper)
        self.assertEqual(result["status"], "recovery_required", result)
        self.assertEqual(
            # Reverse order: source intelligence and content never applied; then the
            # output/config owner's typed refusal.
            result["compensation"][:3],
            [
                {"owner": "source intelligence", "status": "refused_before_write"},
                {"owner": "content", "status": "refused_before_write"},
                {
                    "owner": "output/config",
                    "status": "recovery_required",
                    "error": "project.layout.foreign_state",
                },
            ],
        )
        self.assertFalse(os.path.lexists(lineage))  # never moved back
        kept = [
            path
            for path in (self.root / "litai/.literate").rglob(
                "*repository-lineage.lock"
            )
            if path.lstat().st_ino == inode
        ]
        self.assertEqual(len(kept), 1)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CreatingReceiptTests(LegacyFixture):
    def test_a_substituted_lock_file_is_never_adopted(self):
        """Counter (Codex finding 2): the held descriptor must be the node the
        creating ``O_EXCL`` descriptor created; a substitute refuses."""
        from literate_ai.adapters.lifecycle_lock import (
            hold_lifecycle_lock_coordinate,
        )

        rows, receipt = composer._create_lifecycle_coordinate(self.root)
        self.assertIsNotNone(receipt)
        lock = composer._lifecycle_coordinate(self.root, self.root)
        try:
            self.assertEqual(
                sorted(rows),
                sorted(
                    lock.relative_to(self.root).as_posix()
                    for lock in (lock, lock.parent, lock.parent.parent)
                ),
            )
            os.rename(lock, lock.parent / "created-original")
            lock.write_bytes(b"")
            with hold_lifecycle_lock_coordinate(lock, operation="test") as owner:
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    composer._require_held_receipt(owner, receipt)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        finally:
            os.close(receipt)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class MetadataPreexistingLockTests(LegacyFixture):
    def test_missing_preexisting_lock_refuses_instead_of_a_replacement(self):
        """Counter: the rollback never creates a replacement for a root lock
        coordinate that existed before the migration."""
        lineage = self.root / _LINEAGE_LOCK
        self.assertTrue(lineage.is_file())
        plan = self.apply_metadata()
        moved = self.root.parent / "lineage-elsewhere.lock"
        shutil.move(lineage, moved)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            recover_legacy_layout_migration(
                self.root, plan["plan_identity"], acknowledge=True
            )
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertIn(_LINEAGE_LOCK, str(raised.exception))
        self.assertFalse(os.path.lexists(lineage))
        self.assertTrue((self.root / "litai").is_dir())  # nothing moved back


def _foreign_acl(path: Path) -> None:
    """A real POSIX access ACL with mask 0: same inode and mode 0600, but a
    different native security identity (Codex restored-ACL counter)."""
    import struct

    entries = [
        (1, 6, 0xFFFFFFFF),  # user::rw-
        (2, 6, os.geteuid() + 111),  # user:<other>:rw-
        (4, 0, 0xFFFFFFFF),  # group::---
        (16, 0, 0xFFFFFFFF),  # mask::---
        (32, 0, 0xFFFFFFFF),  # other::---
    ]
    acl = struct.pack("<I", 2) + b"".join(
        struct.pack("<HHI", tag, perm, uid) for tag, perm, uid in entries
    )
    os.setxattr(path, "system.posix_acl_access", acl)


@unittest.skipUnless(hasattr(os, "setxattr"), "POSIX ACL counter")
class RestoredSecurityCounters(unittest.TestCase):
    """The ACTUAL ``_restore_retired_locks`` helper over a modelled journal
    (not a full recovery): the bound security is required on the
    already-restored path too, and a crash-resumed restore refuses an ACL
    change made after the move, preserving the foreign state."""

    def setUp(self):
        from literate_ai.adapters import project_layout_output_owner as owner

        self.owner = owner
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / ".literate").mkdir()
        self.live = self.root / _LINEAGE_LOCK
        self.live.write_bytes(b"\0")
        self.live.chmod(0o600)
        self.journal = self.root / "journal"
        self.locks = self.journal / owner._LOCKS
        self.locks.mkdir(parents=True)

    def journal_for(self, node, security):
        intent = {
            "locks_node": list(self.owner.directory_node(self.locks)),
            "plan": {
                "effects": [
                    {"kind": "retire-lock", "path": _LINEAGE_LOCK, "security": security}
                ]
            },
        }
        (self.journal / "retired-locks.json").write_text(
            json.dumps(
                [
                    {
                        "state": "retired",
                        "path": _LINEAGE_LOCK,
                        "kind": "file",
                        "retained": "00000-repository-lineage.lock",
                        "node": node,
                        "security": security,
                    }
                ]
            )
        )
        return intent

    def acl_or_skip(self, path):
        try:
            _foreign_acl(path)
        except OSError as exc:  # pragma: no cover - filesystem without ACLs
            self.skipTest(f"no POSIX ACL support: {exc}")

    def test_already_restored_node_with_a_foreign_acl_refuses(self):
        node = self.owner._node(self.live, "file")
        intent = self.journal_for(node, native_security_identity(self.live))
        self.acl_or_skip(self.live)
        changed = native_security_identity(self.live)
        self.assertEqual(self.owner._node(self.live, "file"), node)  # same node
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.owner._restore_retired_locks(self.root, self.journal, intent, None)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertEqual(native_security_identity(self.live), changed)  # preserved

    def test_crash_resumed_restore_refuses_an_acl_changed_after_the_move(self):
        retained = self.locks / "00000-repository-lineage.lock"
        os.rename(self.live, retained)
        node = self.owner._node(retained, "file")
        intent = self.journal_for(node, native_security_identity(retained))
        restored = self.owner._restore_retired_locks(
            self.root, self.journal, intent, None
        )
        self.assertEqual(restored, [_LINEAGE_LOCK])  # the interrupted first run
        self.assertEqual(self.owner._node(self.live, "file"), node)
        self.acl_or_skip(self.live)
        changed = native_security_identity(self.live)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.owner._restore_retired_locks(self.root, self.journal, intent, None)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertEqual(native_security_identity(self.live), changed)
        self.assertEqual(self.owner._node(self.live, "file"), node)
        # Control: the untouched journal re-run is idempotent.
        os.removexattr(self.live, "system.posix_acl_access")
        self.live.chmod(0o600)
        self.assertEqual(
            self.owner._restore_retired_locks(self.root, self.journal, intent, None),
            [],
        )


@unittest.skipUnless(os.name == "posix", "witnessed stage counter")
class WitnessedParentBindingCounter(unittest.TestCase):
    """``publish_witnessed_directory`` binds the publication to the ORIGINAL
    creating-parent witness: a parent changed after the creator returned
    refuses typed, the witnessed stage is preserved and nothing is published."""

    def test_parent_changed_after_creation_refuses(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_filesystem as filesystem
        from literate_ai.adapters.project_layout_migration import (
            publish_witnessed_directory,
        )

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        parent = Path(temporary.name).resolve() / "shared"
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)
        real = filesystem.create_witnessed_stage
        made = []

        def then_change_parent(*args, **kwargs):
            stage = real(*args, **kwargs)
            made.append(stage)
            parent.chmod(0o750)  # a recapture would silently accept this
            return stage

        with patch.object(filesystem, "create_witnessed_stage", then_change_parent):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                publish_witnessed_directory(parent / ".litai-locks")
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertFalse(os.path.lexists(parent / ".litai-locks"))
        self.assertTrue(made[0].path.is_dir())  # the stage is preserved


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class RenewCompensationCensusTests(unittest.TestCase):
    """Integration-3 (Codex CENSUS GAP): the EXACT whole-root/security census
    of a NON-EMPTY RENEW rollback. Fixture: the MANDATORY stale-Flavor
    catalog RENEW (``StaleCatalogRenewalStepTests``: the inherited Component's
    pair was produced against an earlier Flavor revision, so the normal
    producer RENEWS it through a real @3 journal, taking its Component
    operation/audit/lock store locks mid-update). EVERY registered owner in
    the registered order; a failure injected after output/config. The
    compensated tree must equal the original census EXACTLY apart from the
    reported ``retained_coordination`` rows and the retained journals
    (core-16 ``census_delta``; no prefix, name or lock-directory waiver).

    Evidence: CURRENT-source fixture, modeled initialization origin; NOT
    published 1.3.1; NOT native Windows/Darwin."""

    def setUp(self):
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_renewal_step import (
            _initialize_component_catalog_project,
        )
        from tests.support.fixtures_test_repository_updates import origin

        _initialize_component_catalog_project(self, stale="flavor")
        registered = composer.default_steps()
        self.assertEqual(
            [step.name for step in registered],
            [
                "metadata",
                "catalog",
                "framework",
                "renewal",
                "finalization",
                "output/config",
                "content",
                "source intelligence",
            ],
        )
        self.origin = origin
        bound = origin()
        self.steps = tuple(
            content_step(origin_provider=lambda: bound)
            if step.name == "content"
            else step
            for step in registered
        )

    def modeled(self):
        """The modeled initialization origin, plus the content owner's parent
        snapshot source answering ONLY from this fixture's own lineage and
        inherited catalogs (as content's ``_Parent`` journeys model it; no
        network, no upstream change), under the reviewed content inputs."""
        from contextlib import ExitStack
        from types import SimpleNamespace
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_framework_resources as res
        from literate_ai.adapters.project_layout_content_step import content_inputs
        from tests.critical.test_update_layout_content import _STAMP, replace_lineage

        stack = ExitStack()
        stack.enter_context(
            patch.object(res, "_read_current_origin", return_value=self.origin())
        )
        stack.enter_context(
            patch(
                "literate_ai.application.repository_lineage.resolve_repository_lineage",
                lambda selection, _provider: self.lineage,
            )
        )
        stack.enter_context(
            patch(
                "literate_ai.adapters.repository_catalogs.plan_inherited_catalogs",
                lambda lineage, _provider: replace_lineage(self.catalogs, lineage),
            )
        )
        provider = SimpleNamespace(
            update_blobs=lambda *_args: {},
            deadline_evidence={},
            list_remote_heads=lambda _url: (),
        )
        stack.enter_context(
            content_inputs(
                composer.content_decisions(),
                None,
                provider=provider,
                # ONE reviewed provenance instant for plan and apply (the
                # apply's locked re-plan binds it, as content's journeys do).
                provenance_time=_STAMP,
            )
        )
        return stack

    def test_nonempty_renew_rollback_restores_the_exact_census(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        with self.modeled():
            plan = composer.plan_update_layout(
                self.root,
                _DECISIONS,
                steps=self.steps,
                content=composer.content_decisions(),
            )
        self.assertTrue(plan["applicable"], plan["blockers"])
        rows = {row["owner"]: row for row in plan["steps"]}
        renew = [e for e in rows["renewal"]["effects"] if e["action"] == "renew"]
        self.assertTrue(renew, "the fixture must plan a real RENEW")
        identity = rows["renewal"]["plan_identity"]
        before = secure_census(self.root)
        seen = {}

        def boom(owner):
            if owner == "renewal":
                # The RENEW really happened: its @3 journal is terminal.
                seen["journals"] = catalog.terminal_catalog_renewal_journals(
                    self.root, identity
                )
            if owner == "output/config":
                raise ValueError("injected after a non-empty RENEW")

        with self.modeled():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                audit=lambda *_a, **_k: (),
                after_step=boom,
                content=composer.content_decisions(),
            )
        self.assertTrue(seen.get("journals"), "the RENEW journal was never terminal")
        self.assertEqual(result["status"], "compensated", result)
        statuses = [(row["owner"], row["status"]) for row in result["compensation"]]
        self.assertEqual(
            [owner for owner, _status in statuses],
            [
                "content",
                "output/config",
                "finalization",
                "renewal",
                "framework",
                "catalog",
                "metadata",
            ],
        )
        self.assertIn(("renewal", "compensated"), statuses)
        self.assertEqual(
            census_delta(self, self.root, before, result),
            [],
            "census differences outside the reported retained set",
        )


@unittest.skipUnless(os.name == "posix", "POSIX envelope fixture")
class RetainedJournalAdmissionTests(unittest.TestCase):
    """Short controls for ``require_own_retained_journal`` (Codex review of
    int5-renew1): the census exempts a retained entry ONLY as this envelope's
    own, decoded by its owner at its recorded node, inside the ACTUAL
    coordination container (``.git`` for a Git toplevel, ROOT_COORDINATION
    otherwise). A forged or foreign ``compensated-update-*`` is never
    exempted. Real envelope owner (publish, mark, retire); no full update."""

    def setUp(self):
        import subprocess

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.subprocess = subprocess

    def project(self, *, git: bool) -> Path:
        from literate_ai.adapters.project_layout_migration import layout_coordination

        root = Path(self.temporary.name) / ("git" if git else "plain")
        root.mkdir(mode=0o700)
        root = root.resolve()
        if git:
            self.subprocess.run(
                ["git", "init", "-q", str(root)], check=True, capture_output=True
            )
        else:
            (root / ROOT_COORDINATION).mkdir(mode=0o700)
        coordination = layout_coordination(root)
        self.assertEqual(coordination.scope, "git-toplevel" if git else "no-git")
        return root

    def compensated(self, root: Path, plan_identity: str) -> dict:
        from literate_ai.adapters.project_layout_migration import layout_coordination
        from literate_ai.adapters.project_layout_update_envelope import (
            mark_envelope,
            publish_envelope,
            retire_compensated_envelope,
        )

        coordination = layout_coordination(root)
        value = publish_envelope(
            coordination,
            {
                "project": str(root),
                "update_plan_identity": plan_identity,
                "steps": [{"owner": "metadata", "plan_identity": "urn:test:m"}],
                "pending_qualification": [],
            },
        )
        mark_envelope(coordination, root, "compensated")
        retained = retire_compensated_envelope(coordination, root)
        return {
            "status": "compensated",
            "update_plan_identity": plan_identity,
            "envelope_identity": value["identity"],
            "retained": [retained],
        }

    def relative(self, root: Path, entry: str) -> str:
        return os.path.relpath(entry, root).replace(os.sep, "/")

    def test_git_toplevel_admits_its_own_envelope_in_dot_git_only(self):
        root = self.project(git=True)
        result = self.compensated(root, "urn:test:plan-git")
        relative = self.relative(root, result["retained"][0])
        self.assertTrue(relative.startswith(".git/compensated-update-"), relative)
        require_own_retained_journal(root, result, relative)
        # The rest of .git is NOT exempted by the census.
        with self.assertRaises(AssertionError):
            require_own_retained_journal(root, result, ".git/hooks")

    def test_no_git_admits_its_own_envelope_in_the_root_coordinate(self):
        root = self.project(git=False)
        result = self.compensated(root, "urn:test:plan-plain")
        relative = self.relative(root, result["retained"][0])
        self.assertEqual(Path(relative).parent.as_posix(), ROOT_COORDINATION)
        require_own_retained_journal(root, result, relative)

    def test_forged_foreign_compensated_envelopes_are_never_exempted(self):
        from literate_ai.adapters.project_layout_migration import layout_coordination
        from literate_ai.adapters.project_layout_update_envelope import (
            COMPENSATED_PREFIX,
        )

        for git in (True, False):
            with self.subTest(git=git):
                root = self.project(git=git)
                container = layout_coordination(root).container
                result = self.compensated(root, f"urn:test:own-{git}")
                own = self.relative(root, result["retained"][0])
                before = secure_census(root)
                # 1. a same-bytes COPY renamed to its own inode: the recorded
                #    native node differs, so it is not this envelope.
                staging = container / "forged-staging"
                shutil.copytree(root / own, staging)
                copy = container / f"{COMPENSATED_PREFIX}{staging.lstat().st_ino}"
                staging.rename(copy)
                forged = {**result, "retained": [str(copy)]}
                with self.assertRaises((AssertionError, ProjectLayoutPlanError)):
                    require_own_retained_journal(
                        root, forged, self.relative(root, str(copy))
                    )
                # 2. a genuine compensated envelope of ANOTHER update listed
                #    beside ours: two envelopes are refused, and alone it does
                #    not bind this result's identities.
                other = self.compensated(root, f"urn:test:foreign-{git}")
                foreign = self.relative(root, other["retained"][0])
                with self.assertRaises(AssertionError):
                    require_own_retained_journal(
                        root,
                        {
                            **result,
                            "retained": [*result["retained"], *other["retained"]],
                        },
                        foreign,
                    )
                with self.assertRaises(AssertionError):
                    require_own_retained_journal(
                        root, {**result, "retained": other["retained"]}, foreign
                    )
                # 3. unreported foreign entries stay visible in the census.
                delta = census_delta(self, root, before, result)
                self.assertIn(self.relative(root, str(copy)), delta)
                self.assertIn(foreign, delta)
                self.assertNotIn(own, delta)

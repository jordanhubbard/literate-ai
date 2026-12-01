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
        case.assertEqual(Path(relative).parent.as_posix(), ROOT_COORDINATION, relative)
        case.assertTrue((root / relative).is_dir(), relative)
        subtrees.add(relative)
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
        # CORE chain only (Codex): select the intended registered core owners
        # explicitly and assert their order; a branch that registers further
        # owners (content, source intelligence) keeps this module's scope and
        # assertions unchanged. The full combined chain and the canonical
        # census are separate, required work.
        core = ["metadata", "catalog", "framework", "finalization", "output/config"]
        registered = composer.default_steps()
        self.steps = [step for step in registered if step.name in core]
        # RELATIVE order of the selected owners only: the current core inserts
        # renewal before finalization, so no registered-prefix assumption.
        self.assertEqual([step.name for step in self.steps], core)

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
            [
                ("output/config", "compensated"),
                ("finalization", "refused_before_write"),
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
            self.assertEqual((security["uid"], security["gid"]), (os.getuid(), os.getgid()))
            self.assertEqual(security["mode"], row["node"][2])
            self.assertIn("acl", security)
            witness = json.loads(Path(row["witness"]).read_bytes())
            if row["owner"] == "composer":
                self.assertEqual(witness["created_coordination"][path]["node"], row["node"])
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
            n for n in os.listdir(coordination.container)
            if n.startswith("compensated-update-")
        ]
        source = coordination.container / name
        good = json.loads((source / "envelope.json").read_bytes())
        rows = good["created_coordination"]
        lock = next(k for k in rows if k.endswith("lifecycle.lock"))
        forged = {
            "application path": {**rows, "src/main.py": rows[lock]},
            "other project digest": {
                **rows, ".litai-locks/" + "0" * 64 + "/lifecycle.lock": rows[lock]
            },
            "wrong kind": {**rows, lock: {**rows[lock], "kind": "directory"}},
            "extra security field": {
                **rows, lock: {**rows[lock], "security": {**rows[lock]["security"], "x": 1}}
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
                (stage / "envelope.json").write_bytes(canonical_json_bytes(value) + b"\n")
                (stage / "compensated").write_bytes((value["identity"] + "\n").encode())
                target = coordination.container / f"compensated-update-{stage.stat().st_ino}"
                stage.rename(target)
                try:
                    if label == "control":
                        require_retired_compensated(coordination, self.root, target.name)
                        continue
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        require_retired_compensated(coordination, self.root, target.name)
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
            result["compensation"][0],
            {
                "owner": "output/config",
                "status": "recovery_required",
                "error": "project.layout.recovery_conflict",
            },
        )
        self.assertEqual(lineage.read_bytes(), b"foreign")
        kept = [
            path
            for path in (self.root / "litai/.literate").rglob("*repository-lineage.lock")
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
            result["compensation"][0],
            {
                "owner": "output/config",
                "status": "recovery_required",
                "error": "project.layout.foreign_state",
            },
        )
        self.assertFalse(os.path.lexists(lineage))  # never moved back
        kept = [
            path
            for path in (self.root / "litai/.literate").rglob("*repository-lineage.lock")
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

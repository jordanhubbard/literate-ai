"""Durable before/after custody for the content owner (PROJECT-LAYOUT-001 G7, §6.3).

``apply_project_update(..., _journal=ContentJournal(...))`` routes the existing
content owner's writes through this journal. It is the same owner with durable
custody, not a new writer:

- The journal ``litai/.literate/content-update-<digest>/`` is staged under a
  name derived from the same digest and published no-replace BEFORE the first
  effect. Its ``intent.json`` lists every effect (path, the pre-image's bytes
  identity, native node and complete security identity, the post-image's bytes
  identity and mode) and the ORIGINAL planned parent of every target: the
  native node of an existing parent, or the index of a directory this journal
  creates. The intent binds its own creation witness and is sealed by a
  self-witnessed digest record (``intent.seal``).
- Every move pins the RECORDED parents (never freshly captured IDs).
- A replaced or removed file's ORIGINAL node is moved (no-replace) into
  ``before/<n>``: the pre-image is the original inode itself.
- A new or replacement file is created exclusively in ``after/<n>``; the
  owner-issued NATIVE witness (node and security) is taken at creation from
  the creating descriptor (Windows: the held handle; no reopen) and recorded,
  with the bytes identity, in a self-witnessed ``w-<n>.json`` before the node
  is moved no-replace to its target. A replacement copies its pre-image's
  owner/group/ACL and mode and must equal that policy before publication.
- A new directory is created inside the private journal (``dirs/<k>``),
  witnessed there and recorded (``d-<k>.json``) BEFORE it is published
  no-replace to its target; a directory the journal did not issue is never
  claimed.

Recovery (``recover_content_update``) reverses only still-owned exact states.
A target that is the recorded post-image (node + bytes + security) goes back
into the journal; the recorded pre-image is moved back only while its node,
bytes and security are exactly the journaled ones, and is re-proved after the
move. Anything else is a foreign change: that entry refuses and is reported,
the others recover, and the journal is never marked rolled back. Nothing is
ever unlinked; the journal stays as evidence. ``admit_content_residue`` is the
canonical decoder proof a later metadata rollback uses to carry a rolled-back
content journal as this owner's residue.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.initialized_records import ProjectUpdateError
from literate_ai.adapters.project_layout_filesystem import (
    charge_access,
    charged_lexists,
    charged_listdir,
)
from literate_ai.contracts import canonical_json_bytes

SCHEMA = "literate-ai/content-update-journal@1"
RECORD_SCHEMA = "literate-ai/content-update-record@1"
_PREFIX = "content-update-"
_STAGE = ".content-stage-"
_AREAS = ("before", "after", "dirs")
_MAX_ENTRIES = 8192
_MAX_RECORD = 16 * 1024 * 1024


def _fail(code: str, message: str):
    raise ProjectUpdateError(f"project.update_journal_{code}", message)


def _sha(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _digest(identity: str) -> str:
    if type(identity) is not str or not identity:
        _fail("invalid", "content journal identity must be text")
    return hashlib.sha256(identity.encode()).hexdigest()[:24]


def journal_name(identity: str) -> str:
    return _PREFIX + _digest(identity)


def _metadata_directory(root: Path) -> Path:
    from literate_ai.projects import ProjectConfigurationStore

    context = ProjectConfigurationStore.context(Path(root))
    if context.framework_root == context.root:
        _fail("uncontained", "the content journal lives in a contained project")
    return context.framework_path(".literate")


def journal_path(root: Path, identity: str) -> Path:
    """The ACTIVE coordinate of this identity's attempt chain (int7: the
    canonical name unless a compensated PARTIAL resume issued a successor
    attempt; earlier attempts are never moved)."""
    from literate_ai.adapters.project_layout_rolled_back import active

    return active(_metadata_directory(root), journal_name(identity))


def _node(value) -> list[int]:
    return [value.st_dev, value.st_ino, value.st_mode]


def _security_of(descriptor: int) -> dict:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    if os.name == "nt":
        import msvcrt

        return native_security_identity_of_handle(msvcrt.get_osfhandle(descriptor))
    return native_security_identity_of_handle(descriptor)


def _security_at(path: Path) -> dict:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    return native_security_identity(path)


def _apply_security(descriptor: int, wanted: dict) -> None:
    """Give a freshly created node its pre-image's complete security policy."""
    if wanted.get("kind") != "posix":
        return  # Windows: compared (below), never silently rewritten here.
    current = _security_of(descriptor)
    try:
        if (current["uid"], current["gid"]) != (wanted["uid"], wanted["gid"]):
            os.fchown(descriptor, wanted["uid"], wanted["gid"])
        for name, value in sorted(wanted["acl"].items()):
            present = _security_of(descriptor)["acl"].get(name)
            if value is None and present is not None:
                os.removexattr(descriptor, name)
            elif value is not None and value != present:
                os.setxattr(descriptor, name, bytes.fromhex(value))
        os.fchmod(descriptor, wanted["mode"])
    except (OSError, AttributeError) as exc:
        _fail(
            "security",
            "a replacement cannot keep its pre-image's access control "
            f"({type(exc).__name__}); refused before publication",
        )


def _create(
    path: Path,
    build: Callable[[list, dict], bytes],
    *,
    mode: int,
    security: dict | None = None,
):
    """Create a fresh leaf exclusively; witness it from the CREATING descriptor.

    ``build(node, security)`` returns the bytes after the witness is taken
    (so a record may bind its own creation witness). Returns the witness."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        if os.name != "nt":
            os.fchmod(descriptor, mode)
        if security is not None:
            _apply_security(descriptor, security)
        opened = os.fstat(descriptor)
        witness = (_node(opened), _security_of(descriptor))
        if security is not None and witness[1] != security:
            _fail(
                "security",
                "a replacement would change its pre-image's access control; "
                "refused before publication",
            )
        content = build(*witness)
        view = memoryview(content)
        while view:
            view = view[os.write(descriptor, view) :]
        os.fsync(descriptor)
        live = path.lstat()
        if _node(live)[:2] != witness[0][:2] or _node(os.fstat(descriptor)) != _node(
            opened
        ):
            _fail("foreign", f"created journal node changed: {path.name}")
        return witness
    finally:
        os.close(descriptor)


def _flush(directory: Path) -> None:
    from literate_ai.adapters.project_layout_filesystem import (
        flush_migration_directory,
    )

    flush_migration_directory(directory)


def _record_bytes(value: dict) -> bytes:
    return canonical_json_bytes(value) + b"\n"


def _write_record(path: Path, value: dict) -> None:
    """A self-witnessed canonical record: it binds its own creation witness."""

    def build(node, security):
        return _record_bytes(
            {
                **value,
                "schema": RECORD_SCHEMA,
                "self": {"node": node, "security": security},
            }
        )

    _create(path, build, mode=0o600)


def _read_bounded(path: Path) -> tuple[bytes, os.stat_result]:
    charge_access(path)
    node = path.lstat()
    if (
        stat_is_link_or_reparse(node)
        or not stat.S_ISREG(node.st_mode)
        or node.st_nlink != 1
        or node.st_size > _MAX_RECORD
    ):
        _fail("foreign", f"journal member is not a bounded direct file: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if _node(opened)[:2] != _node(node)[:2]:
            _fail("foreign", f"journal member changed while opened: {path.name}")
        chunks, total = [], 0
        while True:
            chunk = os.read(descriptor, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_RECORD:
                _fail("foreign", f"journal member exceeds its bound: {path.name}")
            chunks.append(chunk)
        return b"".join(chunks), opened
    finally:
        os.close(descriptor)


def _exact_file(path: Path, node: list, identity: str, security: dict) -> bool:
    """Whether ``path`` is EXACTLY the recorded node, bytes and security."""
    charge_access(path)
    try:
        live = path.lstat()
    except FileNotFoundError:
        return False
    if _node(live) != node:
        return False
    content, opened = _read_bounded(path)
    return (
        _node(opened) == node
        and _sha(content) == identity
        and _security_at(path) == security
    )


def _read_record(path: Path, expected_keys: set[str]) -> dict:
    content, opened = _read_bounded(path)
    try:
        value = json.loads(content)
    except (ValueError, UnicodeError):
        _fail("invalid", f"journal record is not JSON: {path.name}")
    if (
        type(value) is not dict
        or set(value) != expected_keys | {"schema", "self"}
        or value["schema"] != RECORD_SCHEMA
        or content != _record_bytes(value)
    ):
        _fail("invalid", f"journal record is not canonical: {path.name}")
    witness = value["self"]
    if (
        type(witness) is not dict
        or set(witness) != {"node", "security"}
        or witness["node"] != _node(opened)
        or witness["security"] != _security_at(path)
    ):
        _fail("foreign", f"journal record is not its owner-witnessed node: {path.name}")
    return value


def _read_bound(record: Path, keys: set[str], digest: str, **exact) -> dict:
    """A record of THIS journal: its own native witness, the exact digest of
    this journal's sealed intent, and every named value exactly."""
    value = _read_record(record, keys | {"journal"})
    if value["journal"] != digest or any(
        value[key] != expected for key, expected in exact.items()
    ):
        _fail(
            "foreign", f"journal record binds another journal or value: {record.name}"
        )
    return value


def _marker(journal: Path, name: str, identity: str, digest: str) -> dict:
    """The ONE canonical marker reader (recovery, archive, admission)."""
    return _read_bound(
        journal / name,
        {"marker", "plan_identity"},
        digest,
        marker=name,
        plan_identity=identity,
    )


def _require_custody(root: Path) -> None:
    from literate_ai.adapters.lifecycle_lock import (
        require_lifecycle_owner_of_generations,
    )
    from literate_ai.adapters.project_layout_lease import (
        current_layout_lease,
        require_layout_lease,
    )

    try:
        require_layout_lease(current_layout_lease(root), root)
        require_lifecycle_owner_of_generations(root)
    except Exception as exc:  # typed below; the original stays chained
        raise ProjectUpdateError(
            "project.update_journal_custody",
            "content journal writes require the update's layout lease and "
            "lifecycle owner",
        ) from exc


def _confined(root: Path, relative: str) -> Path:
    from literate_ai.adapters.initialized_records import _project_path
    from literate_ai.contracts.paths import canonical_relative_posix_path

    if type(relative) is not str:
        _fail("invalid", "content journal path must be text")
    value = canonical_relative_posix_path(relative, label="content journal path")
    if value.as_posix() != relative or value.parts[0] == ".git":
        _fail("invalid", f"content journal path is not canonical: {relative}")
    return _project_path(root, relative)


def _directory_node(path: Path) -> list[int]:
    from literate_ai.adapters.exclusive_directory import directory_node

    return list(directory_node(path))


def _explicit_mode(write: dict) -> int | None:
    """A write's EXPLICIT post-image mode (catalog files: the repository
    owner's 0o644/0o755 rule), or None: the pre-image's mode is kept, and a
    new file is private (0o600), as the unjournaled owners do."""
    if "mode" not in write or write["mode"] is None:
        return None
    mode = write["mode"]
    if type(mode) is not int or mode & ~0o777 or write["after"] is None:
        _fail("invalid", f"an explicit mode needs a post-image: {write['path']}")
    return mode


def effect_rows(writes: list[dict]) -> list[dict]:
    """The closed, bindable effect set of a write list (bytes identities and
    every explicit post-image mode)."""
    rows = []
    for write in writes:
        row = {
            "path": write["path"],
            "before": None if write["before"] is None else _sha(write["before"]),
            "after": None if write["after"] is None else _sha(write["after"]),
            "proof": write.get("proof", "content"),
        }
        mode = _explicit_mode(write)
        if mode is not None:
            row["mode"] = mode
        if "bound" in write:
            # An owner input the post-image depends on (e.g. the provenance
            # timestamp), fixed once at planning and bound with the effect.
            row["bound"] = dict(write["bound"])
        rows.append(row)
    return rows


@dataclass
class ContentJournal:
    """One content apply's durable custody, keyed by its BOUND plan identity.

    ``expected`` is the bound effect set (``effect_rows``): the actual writes
    must equal it exactly before the journal is published. ``after_phase`` is
    the crash-injection seam for tests (a raised ``BaseException`` that is not
    an ``Exception`` models a killed process: no in-process recovery runs)."""

    root: Path
    identity: str
    expected: list | None = None
    after_phase: Callable[[str], None] | None = None
    directory: Path | None = field(default=None, init=False)
    _intent: dict | None = field(default=None, init=False)
    _digest: str | None = field(default=None, init=False)

    def _phase(self, name: str) -> None:
        if self.after_phase is not None:
            self.after_phase(name)

    def apply(
        self,
        writes: list[dict],
        *,
        validator: Callable[[Path], object] | None = None,
    ) -> dict:
        """Journal, then apply ``writes`` in order; validate; mark completed.

        Each write is ``{"path", "before": bytes|None, "after": bytes|None}``.
        An ordinary failure recovers in-process through the same recovery as
        a crash, then re-raises."""
        root = Path(self.root)
        _require_custody(root)
        if self.expected is not None and effect_rows(writes) != list(self.expected):
            raise ProjectUpdateError(
                "project.update_local_changed",
                "content writes differ from the bound effect set; re-plan",
            )
        if not writes:
            return {"journal": None, "entries": 0}
        if len({write["path"] for write in writes}) != len(writes):
            _fail("invalid", "a content journal names one path once")
        if len(writes) > _MAX_ENTRIES:
            _fail("invalid", "content journal exceeds its entry bound")
        self.directory = journal_path(root, self.identity)
        entries, directories = self._prepare(root, writes)
        self._publish(root, entries, directories)
        self._phase("intent")
        try:
            self._apply(root, writes)
            if validator is not None:
                validator(root)
            self._phase("validated")
            _write_record(
                self.directory / "completed",
                {
                    "marker": "completed",
                    "plan_identity": self.identity,
                    "journal": self._digest,
                },
            )
            _flush(self.directory)
            self._phase("completed")
        except Exception as error:
            try:
                report = recover_content_update(root, self.identity)
            except Exception as recovery:
                raise ProjectUpdateError(
                    "project.update_rollback_failed",
                    "content update failed and its journal recovery did not "
                    "complete; run litai update --recover",
                ) from recovery
            if not report["complete"]:
                raise ProjectUpdateError(
                    "project.update_rollback_failed",
                    "content update failed; foreign changes were preserved: "
                    + ", ".join(row["path"] for row in report["foreign"]),
                ) from error
            raise
        return {"journal": str(self.directory), "entries": len(entries)}

    def _prepare(self, root: Path, writes: list[dict]):
        entries, directories = [], []
        for index, write in enumerate(writes):
            path = write["path"]
            target = _confined(root, path)
            if target.is_relative_to(self.directory.parent):
                inside = target.relative_to(self.directory.parent).parts[0]
                if inside.startswith((_PREFIX, _STAGE)):
                    _fail("invalid", "content writes cannot target a content journal")
            before = None
            if write["before"] is not None:
                content, opened = _read_bounded(target)
                if content != write["before"]:
                    raise ProjectUpdateError(
                        "project.update_local_changed",
                        f"{path} changed after planning; re-plan before applying",
                    )
                before = {
                    "identity": _sha(content),
                    "node": _node(opened),
                    "security": _security_at(target),
                }
            elif os.path.lexists(target):
                raise ProjectUpdateError(
                    "project.update_local_changed",
                    f"{path} appeared after planning; re-plan before applying",
                )
            # The ORIGINAL planned parent: an existing node, or a directory
            # this journal creates (index), never a later fresh capture.
            missing, parent = [], target.parent
            while parent != root and not os.path.lexists(parent):
                missing.append(parent.relative_to(root).as_posix())
                parent = parent.parent
            if missing and write["after"] is None:
                _fail("invalid", f"a removal names a missing parent: {path}")
            for name in reversed(missing):
                if name not in [row["path"] for row in directories]:
                    above = Path(name).parent.as_posix()
                    directories.append(
                        {
                            "path": name,
                            "parent": _parent_row(root, above, directories),
                        }
                    )
            after = None
            if write["after"] is not None:
                mode = _explicit_mode(write)
                if mode is None:
                    mode = (
                        stat.S_IMODE(before["node"][2]) if before is not None else 0o600
                    )
                after = {"identity": _sha(write["after"]), "mode": mode}
            entries.append(
                {
                    "index": index,
                    "path": path,
                    "parent": _parent_row(
                        root, target.parent.relative_to(root).as_posix(), directories
                    ),
                    "before": before,
                    "after": after,
                }
            )
        return entries, directories

    def _publish(self, root: Path, entries: list[dict], directories: list[dict]):
        from literate_ai.adapters.exclusive_directory import (
            directory_node,
            publish_directory_exclusive,
        )

        parent = self.directory.parent
        if not parent.is_dir() or parent.is_symlink():
            _fail("uncontained", "the framework metadata directory is unavailable")
        stage = parent / (_STAGE + _digest(self.identity))
        if os.path.lexists(self.directory) and not os.path.lexists(stage):
            self.directory = _successor_attempt(root, self.directory, self.identity)
        if os.path.lexists(self.directory) or os.path.lexists(stage):
            _fail("exists", "a content journal for this plan already exists")
        metadata_node = _directory_node(parent)
        # §7.3 A5 + rev4 §4 (protecting roots ONLY; a no-op elsewhere): the
        # stage and the journal are V names in the shared ``litai/.literate``.
        _retained_effect(root, (stage, self.directory))
        stage.mkdir(mode=0o700)
        stage_node = _directory_node(stage)
        areas = {}
        for name in _AREAS:
            (stage / name).mkdir(mode=0o700)
            areas[name] = _directory_node(stage / name)
        value = {
            "schema": SCHEMA,
            "plan_identity": self.identity,
            "journal_node": stage_node,
            "areas": areas,
            "entries": entries,
            "directories": directories,
        }

        def build(node, security):
            return _record_bytes(
                {**value, "self": {"node": node, "security": security}}
            )

        _create(stage / "intent.json", build, mode=0o600)
        content, _ = _read_bounded(stage / "intent.json")
        self._digest = _sha(content)
        _write_record(stage / "intent.seal", {"intent": self._digest})
        for name in _AREAS:
            _flush(stage / name)
        _flush(stage)
        if _directory_node(parent) != metadata_node:
            _fail("foreign", "the framework metadata directory changed")
        _retained_effect(root, (self.directory,), stage, self.directory, value)
        publish_directory_exclusive(
            stage,
            self.directory,
            expected_source=directory_node(stage),
            expected_parent=directory_node(parent),
        )
        _flush(parent)
        self._intent = value

    def _apply(self, root: Path, writes: list[dict]) -> None:
        from literate_ai.adapters.exclusive_directory import (
            move_file_between_owned_parents_exclusive,
            publish_directory_between_owned_parents_exclusive,
        )

        journal, intent = self.directory, self._intent
        areas = intent["areas"]
        made: dict[int, list] = {}

        def parent_node(row):
            return tuple(row["node"] if "node" in row else made[row["created"]])

        for entry, write in zip(intent["entries"], writes, strict=True):
            index, target = entry["index"], _confined(root, entry["path"])
            for position, directory in enumerate(intent["directories"]):
                if position in made or not (
                    target.parent == root / directory["path"]
                    or target.parent.is_relative_to(root / directory["path"])
                ):
                    continue
                staged = journal / "dirs" / str(position)
                staged.mkdir()
                # Witnessed inside the PRIVATE journal area, before any
                # publication: the node is this owner's own creation.
                node = _directory_node(staged)
                _write_record(
                    journal / f"d-{position}.json",
                    {
                        "directory": directory["path"],
                        "node": node,
                        "journal": self._digest,
                    },
                )
                _flush(journal / "dirs")
                _flush(journal)
                _retained_effect(
                    root,
                    (_confined(root, directory["path"]),),
                    journal,
                    intent=intent,
                )
                publish_directory_between_owned_parents_exclusive(
                    staged,
                    _confined(root, directory["path"]),
                    expected_source=tuple(node),
                    expected_source_parent=tuple(areas["dirs"]),
                    expected_destination_parent=parent_node(directory["parent"]),
                )
                made[position] = node
                self._phase(f"directory:{position}")
            if entry["before"] is not None:
                _retained_effect(root, (target,), journal, intent=intent)
                move_file_between_owned_parents_exclusive(
                    target,
                    journal / "before" / str(index),
                    expected_source=tuple(entry["before"]["node"]),
                    expected_source_parent=parent_node(entry["parent"]),
                    expected_destination_parent=tuple(areas["before"]),
                )
                if not _exact_file(
                    journal / "before" / str(index),
                    entry["before"]["node"],
                    entry["before"]["identity"],
                    entry["before"]["security"],
                ):
                    raise ProjectUpdateError(
                        "project.update_local_changed",
                        f"{entry['path']} changed while it was journaled",
                    )
                _flush(journal / "before")
                self._phase(f"before:{index}")
            if entry["after"] is None:
                continue
            staged = journal / "after" / str(index)
            wanted = None
            if entry["before"] is not None:
                wanted = entry["before"]["security"]
                if wanted.get("kind") == "posix":
                    wanted = {**wanted, "mode": entry["after"]["mode"]}
            node, security = _create(
                staged,
                lambda _node_, _security_, data=write["after"]: data,
                mode=entry["after"]["mode"],
                security=wanted,
            )
            _write_record(
                journal / f"w-{index}.json",
                {
                    "index": index,
                    "path": entry["path"],
                    "node": node,
                    "security": security,
                    "identity": entry["after"]["identity"],
                    "journal": self._digest,
                },
            )
            _flush(journal / "after")
            _flush(journal)
            self._phase(f"staged:{index}")
            _retained_effect(root, (target,), journal, intent=intent)
            move_file_between_owned_parents_exclusive(
                staged,
                target,
                expected_source=tuple(node),
                expected_source_parent=tuple(areas["after"]),
                expected_destination_parent=parent_node(entry["parent"]),
            )
            _flush(target.parent)
            self._phase(f"placed:{index}")


def _intent_paths(journal: Path, intent: dict | None) -> list:
    """Every coordinate THIS owner's witnessed intent names: the journal,
    each entry path and each created directory."""
    paths = [journal]
    if intent is not None:
        paths += [row["path"] for row in intent["entries"]]
        paths += [row["path"] for row in intent["directories"]]
    return paths


def _retained_effect(root, paths, *own, intent=None) -> None:
    """§7.3 A5 + rev4 §4 before ONE effect, inside the composer's protecting
    scope for this root ONLY (a constant no-op elsewhere). V's names come
    from this owner's OWN witnessed records (``own``: the stage and journal
    coordinates; ``intent``: its sealed intent's coordinates)."""
    from literate_ai.adapters.project_layout_historical_retention import (
        scoped_effect,
    )

    names = []
    for item in own:
        if isinstance(item, dict):
            names += _intent_paths(Path(root), item)[1:]
        else:
            names.append(item)
    if intent is not None:
        names += _intent_paths(Path(root), intent)[1:]
    scoped_effect(Path(root), paths, names)


def protected_names(root: Path, identity: str) -> dict:
    """§7.3 rev4 §4: THIS owner's names in protected directories, decoded
    from its OWN sealed intent for ``identity`` (protecting roots)."""
    from literate_ai.adapters.project_layout_historical_retention import (
        scoped_names,
    )

    journal = journal_path(Path(root), identity)
    if not os.path.lexists(journal):
        return {}
    intent = _decode_intent(journal, identity)
    return scoped_names(Path(root), _intent_paths(journal, intent))


def _successor_attempt(root: Path, journal: Path, identity: str) -> Path:
    """Compensated PARTIAL resume (int7): an occupied ACTIVE coordinate is
    admitted ONLY as this owner's OWN rolled-back journal for exactly this
    plan identity (the ONE canonical decoder: sealed owner-witnessed intent,
    recorded nodes, rolled-back marker, exact issued membership) issued as a
    successor step of a retained compensated envelope that preserved the live
    completed metadata placement; the new journal takes the chain's successor
    coordinate and the earlier evidence is never moved. Anything else keeps
    the original ``exists`` refusal."""
    from literate_ai.adapters.project_layout_rolled_back import next_attempt

    def refuse(message):
        _fail("exists", f"a content journal for this plan already exists: {message}")

    if not os.path.lexists(journal / "rolled-back"):
        refuse("not rolled back")
    if not _admit_journal(journal.parent.parent, journal, identity):
        refuse("not decoded as this owner's journal")
    intent = _decode_intent(journal, identity)
    return next_attempt(
        root, "content", identity, journal, intent["journal_node"], refuse
    )


def _parent_row(root: Path, relative: str, directories: list[dict]) -> dict:
    if relative == ".":
        return {"node": _directory_node(root)}
    for position, row in enumerate(directories):
        if row["path"] == relative:
            return {"created": position}
    return {"node": _directory_node(_confined(root, relative))}


def _decode_intent(journal: Path, identity: str) -> dict:
    """The canonical, owner-witnessed, sealed intent of ``identity``."""
    content, opened = _read_bounded(journal / "intent.json")
    try:
        value = json.loads(content)
    except (ValueError, UnicodeError):
        _fail("invalid", "content journal intent is not JSON")
    keys = {
        "schema",
        "plan_identity",
        "journal_node",
        "areas",
        "entries",
        "directories",
        "self",
    }
    if (
        type(value) is not dict
        or set(value) != keys
        or value["schema"] != SCHEMA
        or value["plan_identity"] != identity
        or content != _record_bytes(value)
        or type(value["entries"]) is not list
        or type(value["directories"]) is not list
        or len(value["entries"]) > _MAX_ENTRIES
        or len(value["directories"]) > _MAX_ENTRIES
        or type(value["areas"]) is not dict
        or set(value["areas"]) != set(_AREAS)
    ):
        _fail("invalid", "content journal intent is not this plan's canonical intent")
    witness = value["self"]
    if (
        type(witness) is not dict
        or witness.get("node") != _node(opened)
        or witness.get("security") != _security_at(journal / "intent.json")
    ):
        _fail("foreign", "content journal intent is not its owner-witnessed node")
    seal = _read_record(journal / "intent.seal", {"intent"})
    if seal["intent"] != _sha(content):
        _fail("foreign", "content journal intent differs from its seal")
    if _directory_node(journal) != value["journal_node"]:
        _fail("foreign", "content journal directory was replaced")
    for name in _AREAS:
        if _directory_node(journal / name) != value["areas"][name]:
            _fail("foreign", f"content journal {name} area was replaced")
    for index, entry in enumerate(value["entries"]):
        if (
            type(entry) is not dict
            or set(entry) != {"index", "path", "parent", "before", "after"}
            or entry["index"] != index
            or type(entry["path"]) is not str
        ):
            _fail("invalid", "content journal entry is malformed")
    return {**value, "digest": seal["intent"]}


def applied_content_update(root: Path, identity: str) -> bool:
    journal = journal_path(Path(root), identity)
    if not os.path.lexists(journal):
        return False
    _decode_intent(journal, identity)
    return True


def recover_content_update(root: Path, identity: str) -> dict[str, Any]:
    """Restore still-owned exact pre-images; preserve and report foreign changes."""
    from literate_ai.adapters.exclusive_directory import (
        move_file_between_owned_parents_exclusive,
        publish_directory_between_owned_parents_exclusive,
    )

    root = Path(root)
    _require_custody(root)
    journal = journal_path(root, identity)
    if not os.path.lexists(journal):
        return {"complete": True, "status": "absent", "foreign": [], "restored": []}
    intent = _decode_intent(journal, identity)
    digest = intent["digest"]
    if os.path.lexists(journal / "rolled-back"):
        _marker(journal, "rolled-back", identity, digest)
        return {
            "complete": True,
            "status": "rolled-back",
            "foreign": [],
            "restored": [],
        }
    areas = intent["areas"]
    made = {}
    for position, directory in enumerate(intent["directories"]):
        record = journal / f"d-{position}.json"
        if os.path.lexists(record):
            row = _read_bound(
                record, {"directory", "node"}, digest, directory=directory["path"]
            )
            made[position] = row["node"]

    def parent_node(row):
        if "node" in row:
            return tuple(row["node"])
        if row["created"] not in made:
            return None
        return tuple(made[row["created"]])

    foreign, restored = [], []
    for entry in reversed(intent["entries"]):
        index, path = entry["index"], entry["path"]
        target = _confined(root, path)
        parent = parent_node(entry["parent"])
        try:
            live = target.lstat()
        except FileNotFoundError:
            live = None
        record = journal / f"w-{index}.json"
        witness = (
            _read_bound(
                record,
                {"index", "path", "node", "security", "identity"},
                digest,
                index=index,
                path=path,
                identity=(entry["after"] or {}).get("identity"),
            )
            if os.path.lexists(record)
            else None
        )
        if live is not None and witness is not None and _node(live) == witness["node"]:
            if not _exact_file(
                target, witness["node"], witness["identity"], witness["security"]
            ):
                foreign.append({"path": path, "reason": "post-image changed in place"})
                continue
            _retained_effect(root, (target,), journal, intent=intent)
            move_file_between_owned_parents_exclusive(
                target,
                journal / "after" / str(index),
                expected_source=tuple(witness["node"]),
                expected_source_parent=parent,
                expected_destination_parent=tuple(areas["after"]),
            )
            live = None
        before = entry["before"]
        held = journal / "before" / str(index)
        if before is None:
            if live is not None:
                foreign.append(
                    {"path": path, "reason": "foreign node at a created path"}
                )
            else:
                restored.append(path)
            continue
        if live is not None:
            if not os.path.lexists(held) and _exact_file(
                target, before["node"], before["identity"], before["security"]
            ):
                restored.append(path)  # never moved
                continue
            foreign.append({"path": path, "reason": "foreign node at the target"})
            continue
        # The pre-image moves back ONLY while it is exactly the journaled one.
        if not _exact_file(
            held, before["node"], before["identity"], before["security"]
        ):
            foreign.append(
                {"path": path, "reason": "journaled pre-image changed or left"}
            )
            continue
        _retained_effect(root, (target,), journal, intent=intent)
        move_file_between_owned_parents_exclusive(
            held,
            target,
            expected_source=tuple(before["node"]),
            expected_source_parent=tuple(areas["before"]),
            expected_destination_parent=parent,
        )
        if not _exact_file(
            target, before["node"], before["identity"], before["security"]
        ):
            foreign.append({"path": path, "reason": "pre-image changed while restored"})
            continue
        restored.append(path)
    retained = []
    for position in reversed(range(len(intent["directories"]))):
        if position not in made:
            continue
        directory = intent["directories"][position]
        path = _confined(root, directory["path"])
        held = journal / "dirs" / str(position)
        if os.path.lexists(held):
            if _directory_node(held) != made[position]:
                foreign.append(
                    {
                        "path": directory["path"],
                        "reason": "journaled directory replaced",
                    }
                )
            continue  # never published
        try:
            node = _directory_node(path)
        except (FileNotFoundError, ValueError):
            node = None
        if node != made[position] or any(path.iterdir()):
            foreign.append(
                {
                    "path": directory["path"],
                    "reason": "created directory not owned/empty",
                }
            )
            retained.append(directory["path"])
            continue
        above = parent_node(directory["parent"])
        _retained_effect(root, (path,), journal, intent=intent)
        publish_directory_between_owned_parents_exclusive(
            path,
            held,
            expected_source=tuple(made[position]),
            expected_source_parent=above,
            expected_destination_parent=tuple(areas["dirs"]),
        )
    complete = not foreign
    if complete:
        _write_record(
            journal / "rolled-back",
            {"marker": "rolled-back", "plan_identity": identity, "journal": digest},
        )
        _flush(journal)
    return {
        "complete": complete,
        "status": "rolled-back" if complete else "recovery_required",
        "foreign": foreign,
        "restored": sorted(restored),
        "retained_directories": retained,
        "journal": str(journal),
    }


def admit_content_residue(root: Path, base: Path) -> set[str]:
    """Names (relative to ``base``: the placed ``litai`` directory or the
    metadata journal's ``future``) a later metadata rollback may carry as THIS
    owner's residue.

    Only ROLLED-BACK content journals admit, each by its canonical decoder
    proof: the name is the digest of the intent's own plan identity; the
    intent is canonical, owner-witnessed and sealed; the journal and its areas
    are the recorded directory nodes; the membership is exactly the issued
    records and areas; every retained pre-/post-image and directory in the
    areas is the issued node (pre-images also with their journaled bytes and
    security). A crashed, unpublished stage admits only with its decodable
    intent. Anything else is NOT admitted (the caller then refuses with it
    still in place); there is no prefix waiver.
    """
    root, base = Path(root), Path(base)
    literate = base / ".literate"
    admitted: set[str] = set()
    if not charged_lexists(literate):
        return admitted
    for journal in sorted(literate / name for name in charged_listdir(literate)):
        if journal.name.startswith((_PREFIX, _STAGE)):
            admitted |= _admit_journal(base, journal, None)
    return admitted


def admit_content_step_residue(root: Path, base: Path, expected: str) -> set[str]:
    """``admit_content_residue`` bound to ONE EXPECTED content step identity
    (the metadata rollback's closed successor dispatch): only that identity's
    two canonical coordinates (rolled-back journal, crashed stage) under
    ``base/.literate`` are examined, each by the same canonical decoder proof,
    and the decoded intent must carry exactly ``expected``. Another content
    journal (unrelated history) is never admitted; the caller then refuses
    with it still in place."""
    root, base = Path(root), Path(base)
    literate = base / ".literate"
    admitted: set[str] = set()
    if type(expected) is not str or not expected:
        return admitted
    from literate_ai.adapters.project_layout_rolled_back import chain, unchained

    canonical = _PREFIX + _digest(expected)
    if unchained(literate, canonical):
        return set()  # a sibling off the attempt chain: nothing is admitted
    # int7: every attempt on this identity's chain (earlier attempts stay in
    # place), and the crashed stage, each by the same canonical decoder.
    for journal in (
        *chain(literate, canonical),
        literate / (_STAGE + _digest(expected)),
    ):
        if charged_lexists(journal):
            admitted |= _admit_journal(base, journal, expected)
    return admitted


def _admit_journal(base: Path, journal: Path, expected: str | None) -> set[str]:
    from literate_ai.adapters.project_layout_rolled_back import chain, is_chain_name

    name = journal.name
    try:
        raw = json.loads(_read_bounded(journal / "intent.json")[0])
        identity = raw["plan_identity"]
        if expected is not None and identity != expected:
            return set()
        canonical = (_PREFIX if name.startswith(_PREFIX) else _STAGE) + _digest(
            identity
        )
        if name != canonical and (
            not name.startswith(_PREFIX)
            or not is_chain_name(name, canonical)
            or journal not in chain(journal.parent, canonical)
        ):
            return set()  # off this identity's attempt chain (int7)
        intent = _decode_intent(journal, identity)
        members = _issued_members(
            journal, intent, identity, rolled=name.startswith(_PREFIX)
        )
    except (KeyError, IndexError, TypeError, ValueError, OSError):
        return set()
    prefix = journal.relative_to(base).as_posix()
    return {prefix, *(f"{prefix}/{member}" for member in members)}


def _issued_members(
    journal: Path, intent: dict, identity: str, *, rolled: bool
) -> set[str]:
    """Exact issued membership of one content journal, or refuse."""
    digest = intent["digest"]
    allowed = {"intent.json", "intent.seal", *_AREAS}
    if rolled:
        _marker(journal, "rolled-back", identity, digest)
        allowed |= {"rolled-back"}
        if charged_lexists(journal / "completed"):
            _marker(journal, "completed", identity, digest)
            allowed.add("completed")
    for entry in intent["entries"]:
        record = journal / f"w-{entry['index']}.json"
        if charged_lexists(record):
            allowed.add(record.name)
    for position in range(len(intent["directories"])):
        record = journal / f"d-{position}.json"
        if charged_lexists(record):
            allowed.add(record.name)
    names = set(charged_listdir(journal))
    if not names <= allowed:
        _fail("foreign", "content journal membership differs")
    members = set(names)
    entries = {str(entry["index"]): entry for entry in intent["entries"]}
    for area in _AREAS:
        for leaf in charged_listdir(journal / area):
            path = journal / area / leaf
            if area == "before":
                entry = entries.get(leaf)
                before = None if entry is None else entry["before"]
                if before is None or not _exact_file(
                    path, before["node"], before["identity"], before["security"]
                ):
                    _fail("foreign", f"unissued content pre-image: {leaf}")
            elif area == "after":
                record = journal / f"w-{leaf}.json"
                if leaf not in entries or not charged_lexists(record):
                    _fail("foreign", f"unissued content post-image: {leaf}")
                row = _read_bound(
                    record,
                    {"index", "path", "node", "security", "identity"},
                    digest,
                    index=int(leaf),
                    path=entries[leaf]["path"],
                )
                if not _exact_file(path, row["node"], row["identity"], row["security"]):
                    _fail("foreign", f"content post-image changed: {leaf}")
            else:
                record = journal / f"d-{leaf}.json"
                if not charged_lexists(record):
                    _fail("foreign", f"unissued content directory: {leaf}")
                row = _read_bound(
                    record,
                    {"directory", "node"},
                    digest,
                    directory=intent["directories"][int(leaf)]["path"],
                )
                if _directory_node(path) != row["node"] or bool(charged_listdir(path)):
                    _fail("foreign", f"content directory changed: {leaf}")
            members.add(f"{area}/{leaf}")
    return members


__all__ = [
    "ContentJournal",
    "admit_content_residue",
    "admit_content_step_residue",
    "applied_content_update",
    "effect_rows",
    "journal_name",
    "journal_path",
    "recover_content_update",
]


# int17: register the ORIGINAL residue decoder with the metadata owner from
# THIS module body (never baselined at a callback).
__import__(
    "literate_ai.adapters.project_layout_migration", fromlist=["_"]
).register_successor_residue("content", admit_content_step_residue)

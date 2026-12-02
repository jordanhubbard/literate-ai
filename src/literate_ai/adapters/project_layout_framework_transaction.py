"""Recoverable original framework actions, separate from catalog continuation.

Private intent retains before/after native custody. Source owners expire before
intentional publication; original layout and physical producer fences remain.
Producer renewal/finalization and source retirement are separate lifecycle steps.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import types
from contextlib import ExitStack
from pathlib import Path

from literate_ai import projects
from literate_ai._filesystem import (
    UnsafeFilesystemPathError,
    require_safe_directory,
    stat_identity_value,
)
from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters import project_layout_migration as filesystem
from literate_ai.adapters.exclusive_directory import directory_node
from literate_ai.adapters.project_layout_component_transition import (
    require_current_component_transition,
    require_original_component_transition,
)
from literate_ai.adapters.project_layout_filesystem import charged_lexists
from literate_ai.adapters.project_layout_framework_ingress import (
    close_observed_framework_selection,
    read_existing_framework_authority,
    require_current_observed_framework_selection,
    require_original_observed_framework_selection,
)
from literate_ai.adapters.project_layout_framework_plan import (
    ACTION_GROUPS,
    bound_plan_identity,
    decode_framework_authority_plan,
)
from literate_ai.adapters.project_layout_framework_result import (
    decode_framework_authority_result,
)
from literate_ai.adapters.project_layout_lease import (
    current_layout_lease,
    require_layout_lease,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity, canonical_json_bytes

_JOURNAL_V1 = "literate-ai/project-layout-framework-authority-journal@1"
_JOURNAL_V2 = "literate-ai/project-layout-framework-authority-journal@2"
# v3: the owner records, when it creates them, the complete security witness
# of each moved preimage (``entries[*].security``) and of its own journal
# directories (``journal_security``), so retained members are custody-bound
# by mode AND owner/group/ACL, never by node and bytes alone.
_JOURNAL_V3 = "literate-ai/project-layout-framework-authority-journal@3"
# v4: v3 plus ``bound``: the composer's BOUND (prospective) step identity and
# planned framework token when the update composer applies this owner as a
# successor (else null). The journal is then named by the bound identity, so
# recovery and archival locate it from the envelope's bound step; decoding
# re-proves that the bound identity is EXACTLY this native plan with only its
# ``framework_node`` replaced by the planned token and the identity recomputed.
_JOURNAL_V4 = "literate-ai/project-layout-framework-authority-journal@4"
# v4 also binds the owner's CONTROL files natively (Codex custody counter):
# ``intent_node``/``intent_security`` are the creating descriptor's witness of
# ``intent.json`` itself (the bytes carry their own node), and each terminal
# marker is a canonical record binding its OWN creation witness and this
# intent's identity. A same-bytes, same-policy substitute is another node.
_SCHEMA = _JOURNAL_V4
_WITNESSED = (_JOURNAL_V3, _JOURNAL_V4)
_MARKER_SCHEMA = "literate-ai/project-layout-framework-journal-marker@1"
_DIRECTORIES = ("before", "after", "directories", "coordination", "retired-source")
_CATALOG_RESOLVER = projects.contained_catalog_coordinates
_CATALOG_RESOLVER_CODE = _CATALOG_RESOLVER.__code__


def _verify_catalog_publication(root, plan):
    """Close actual normal resolver reads after native publication, before success."""
    if (
        projects.contained_catalog_coordinates is not _CATALOG_RESOLVER
        or _CATALOG_RESOLVER.__code__ is not _CATALOG_RESOLVER_CODE
    ):
        _fail("original initialized catalog resolver changed during publication")
    definition = projects.ProjectConfigurationStore(root).read().definition
    mixed = {
        name
        for kind, primary in projects.CATALOG_PLACEMENT_ROOTS.items()
        for name in ((primary, "samples") if kind == "component" else (primary,))
        if name in getattr(definition, f"{kind}_roots")
        and "litai/" + name in getattr(definition, f"{kind}_roots")
    }
    expected = {
        source: row["destination"]
        for source, row in plan["placements"].items()
        if source.split("/", 1)[0] in mixed
        and row["owner"] in {"initialized-file", "recorded-converter-file"}
    }
    if expected:
        observed = _CATALOG_RESOLVER(root)
        if any(
            observed.get(source) != destination
            for source, destination in expected.items()
        ):
            _fail("published initialized catalog does not resolve at its original URI")


def _journal_directories(schema):
    if schema == _JOURNAL_V1:
        return ("before", "after", "directories", "coordination")
    if schema in (_JOURNAL_V2, _JOURNAL_V3, _JOURNAL_V4):
        return ("before", "after", "directories", "coordination", "retired-source")
    _fail("unsupported framework journal version")


_MARKERS = {
    "placed": b"framework placement complete\n",
    "rolled-back": b"framework placement rolled back\n",
}


def _fail(message):
    raise ProjectLayoutPlanError("framework_transaction_conflict", message)


def _native_witness(value):
    from literate_ai.adapters.project_layout_predecessor import _security_shape

    node, security = value
    if (
        type(node) is not list
        or len(node) != 3
        or any(type(item) is not int for item in node)
        or not stat.S_ISREG(node[2])
        or not _security_shape(security)
    ):
        _fail("framework control witness is malformed")
    return node, security


def _live_witness(path):
    node = filesystem._file(path)[0]
    return node, native_security_identity(path)


def _write_marker(journal, intent, name):
    """Publish one terminal marker; v4 binds its creation witness."""
    if intent["schema"] != _JOURNAL_V4:
        filesystem._write(journal / name, _MARKERS[name])
        return
    identity = canonical_identity(intent).uri

    def build(node, security):
        return (
            canonical_json_bytes(
                {
                    "schema": _MARKER_SCHEMA,
                    "marker": name,
                    "intent": identity,
                    "node": node,
                    "security": security,
                }
            )
            + b"\n"
        )

    filesystem._write_witnessed(journal / name, build)


def marker_witness(journal, intent, name):
    """Validate a PRESENT marker; return ``(node, security, content)``.

    v4: the record is canonical, names this marker and intent, and its own
    recorded creation witness IS the live node and security. Older journals:
    exact owner bytes only (no native witness was ever recorded)."""
    content = filesystem._file(journal / name)[1]
    if intent["schema"] != _JOURNAL_V4:
        if content != _MARKERS[name]:
            _fail("framework journal marker changed")
        return None, None, content
    try:
        record = json.loads(content, object_pairs_hook=native._unique)
    except ValueError:
        _fail("framework journal marker changed")
    if (
        type(record) is not dict
        or set(record) != {"schema", "marker", "intent", "node", "security"}
        or record["schema"] != _MARKER_SCHEMA
        or record["marker"] != name
        or record["intent"] != canonical_identity(intent).uri
        or canonical_json_bytes(record) + b"\n" != content
    ):
        _fail("framework journal marker changed")
    node, security = _native_witness((record["node"], record["security"]))
    if [node, security] != list(_live_witness(journal / name)):
        _fail("framework journal marker is not its owner-issued node")
    return node, security, content


def journal_path(root, expected):
    from literate_ai.adapters.project_layout_rolled_back import active
    from literate_ai.contracts import ContentIdentity

    ContentIdentity.parse_uri(expected)
    # int7: the ACTIVE coordinate of this plan's attempt chain (the canonical
    # name unless a compensated PARTIAL resume issued a successor attempt).
    return active(Path(root) / "litai/.literate", _canonical_name(expected))


def _canonical_name(expected):
    return "framework-placement-" + canonical_identity({"layout_plan": expected}).digest


def _intent_paths(root, journal, intent):
    """Every root-relative coordinate THIS owner's witnessed intent records
    (its journal, placed destinations, created directories, coordination)."""
    paths = [Path(journal).relative_to(root).as_posix()]
    if intent is not None:
        # The framework intent, or a renewal record that reuses ``_move``
        # (its entries' destinations, when it records them).
        paths += [
            row.get("destination", source)
            for source, row in intent.get("entries", {}).items()
            if type(row) is dict
        ]
        paths += list(intent.get("new_directories", {}))
        paths += list(intent.get("coordination", {}))
    return paths


def _retained_effect(root, paths, *, journal=None, intent=None, extra=()):
    """§7.3 A5 + rev4 §4 before ONE effect (protecting scope ONLY; a no-op
    elsewhere): ``scoped_effect`` with V's names admitted from this owner's
    OWN witnessed records (``journal``/``intent``, the held stage ``extra``)."""
    from literate_ai.adapters.project_layout_historical_retention import (
        scoped_effect,
    )

    own = list(extra)
    if journal is not None:
        own += _intent_paths(Path(root), journal, intent)
    scoped_effect(root, paths, own)


def protected_names(root, expected):
    """§7.3 rev4 §4: THIS owner's names in protected directories, decoded
    from its OWN journal (intent) for ``expected`` (protecting roots)."""
    from literate_ai.adapters.project_layout_historical_retention import (
        scoped_names,
    )

    root = Path(root).absolute()
    journal = journal_path(root, expected)
    if not os.path.lexists(journal):
        return {}
    journal, intent = _decode(root, expected, journal)
    return scoped_names(root, _intent_paths(root, journal, intent))


def _require_retained_token_live(root, token):
    """A RETAINED-SHARED framework token re-validated LIVE: its Q row and
    node, the A5 shared-target proof, every Q row and the child-set rule
    (V's names through the completed steps' witnessed records). Every other
    token: nothing (unchanged)."""
    from literate_ai.adapters.project_layout_framework_plan import is_retained_token

    if is_retained_token(token):
        from literate_ai.adapters.project_layout_historical_retention import (
            require_shared_q_node,
        )

        require_shared_q_node(Path(root), "litai", token)


def _bound(value, plan):
    if value is None:
        return None
    if (
        type(value) is not dict
        or set(value) != {"plan_identity", "framework_node"}
        or type(value["plan_identity"]) is not str
        or bound_plan_identity(plan, value["framework_node"]) != value["plan_identity"]
    ):
        _fail("framework bound step identity is not this native plan's")
    return {
        "plan_identity": value["plan_identity"],
        "framework_node": value["framework_node"],
    }


def _entries(plan):
    plan = decode_framework_authority_plan(plan)
    if type(plan["framework_node"]) is dict:
        # A predecessor-bound (prospective) plan never applies or recovers.
        raise ProjectLayoutPlanError(
            "prospective_apply",
            "a predecessor-bound framework plan never applies; re-plan natively "
            "after the predecessor is published",
        )
    return _action_entries(plan)


def _action_entries(plan):
    """PURE validated action entries of a decoded plan, in slot order.

    No native/prospective policy: the mutator's ``_entries`` adds the
    native-only refusal; P_fw planning uses this over its prospective plan.
    """
    plan = decode_framework_authority_plan(plan)
    if not plan["applicable"]:
        _fail("original framework plan has unresolved required owners")
    result = {}
    # Required siblings exist before a relocated bootstrap can reference them.
    # Slots retain this order in durable intent; reverse recovery follows slots.
    for group in (
        "owned_creations",
        *(name for name in ACTION_GROUPS if name != "owned_creations"),
    ):
        for path, row in sorted(plan[group].items()):
            if path in result:
                _fail("original action coordinates overlap")
            result[path] = {
                **row,
                "group": group,
                "destination": row.get("destination", path),
            }
    if not result:
        _fail("original framework plan has no actions")
    return result


def _guard(root, plan, lease, namespace):
    require_layout_lease(lease, root)
    if namespace is not None:
        namespace.require_current()
    if any(
        [stat_identity_value(value) for value in directory_node(path)] != plan[field]
        for path, field in ((root, "root_node"), (root / "litai", "framework_node"))
    ):
        _fail("original project/framework directory changed")
    filesystem._guard_git(root, plan)
    filesystem._require_framework_git_boundary(root, root / "litai")
    require_layout_lease(lease, root)


def _state(root, journal, source, row):
    target = root / row["destination"]
    staged = native._view(journal / "after" / row["slot"])
    saved = native._view(journal / "before" / row["slot"])
    placed = native._view(target)
    if row["from"] is None:
        if saved is not None:
            _fail("creation gained an original backup")
        if placed is None and native._matches(staged, row, original=False):
            return "original"
        if staged is None and native._matches(placed, row, original=False):
            return "published"
        _fail("creation has an ambiguous or foreign native state")
    original = native._view(root / source)
    if saved is not None and not native._matches(saved, row, original=True):
        _fail("original framework backup changed")
    if staged is not None and not native._matches(staged, row, original=False):
        _fail("staged framework replacement changed")
    if (
        saved is None
        and native._matches(original, row, original=True)
        and staged is not None
    ):
        if target != root / source and placed is not None:
            _fail("original framework destination is occupied")
        return "original"
    if saved is not None and staged is not None and original is None and placed is None:
        return "backed-up"
    if (
        saved is not None
        and staged is None
        and native._matches(placed, row, original=False)
    ):
        if target != root / source and original is not None:
            _fail("retired original coordinate became occupied")
        return "published"
    _fail("original framework action has an unresolved native state")


def _directories(selection, entries):
    root = selection.context.root
    original = {".": list(directory_node(root))}
    created = {}
    for source, row in entries.items():
        parents = set(native._parents(row["destination"]))
        if row["from"] is not None:
            parents.update(native._parents(source))
        for coordinate in sorted(
            parents, key=lambda name: (len(Path(name).parts), name)
        ):
            if coordinate in original or coordinate in created:
                continue
            path = root / coordinate
            require_safe_directory(path.parent, allow_missing=True)
            if os.path.lexists(path):
                original[coordinate] = list(directory_node(path))
            elif coordinate.startswith("litai/"):
                old = selection.observations.get(coordinate.removeprefix("litai/"))
                created[coordinate] = {
                    "mode": old["mode"] if old and old["kind"] == "directory" else 0o755
                }
            else:
                _fail("new original action parent is outside contained authority")
    for coordinate in ("litai", "litai/.literate"):
        original[coordinate] = list(directory_node(root / coordinate))
    created = {
        name: {**created[name], "slot": f"{index:05d}"}
        for index, name in enumerate(
            sorted(created, key=lambda name: (len(Path(name).parts), name))
        )
    }
    return original, created


def _component_records(selection, entries):
    result = []
    for endpoint in selection.component_endpoints:
        require_original_component_transition(endpoint)
        require_current_component_transition(endpoint)
        result.append(
            {
                "source_root": endpoint.source_root,
                "destination_root": endpoint.destination_root,
                "manifest_identity": endpoint.manifest_identity,
                "target_names": list(endpoint.target_names),
            }
        )
    native._validate_components(result, entries)
    coordination = native._coordination_coordinates(result)
    payloads = set(entries) | {row["destination"] for row in entries.values()}
    if (set(coordination) | set(coordination.values())) & payloads:
        _fail("original coordination inode cannot be a payload")
    return result


def _dormant_closure_leaves(root, journal, intent):
    """The source-closure owner's still-dormant reservation leaves of THIS
    journal (``framework_dormant_closure_leaves``: re-proved by node,
    security and record bytes); empty for an intent without reservations."""
    if "closure_reservations" not in intent:
        return set()
    from literate_ai.adapters import (
        project_layout_framework_source_closure as closing,
    )

    return closing.framework_dormant_closure_leaves(root, journal, intent)


def _guard_intent(root, journal, intent):
    if list(directory_node(journal)) != intent["journal_node"]:
        _fail("original framework journal directory changed")
    document = {**intent, "identity": canonical_identity(intent).uri}
    if (
        filesystem._file(journal / "intent.json")[1]
        != canonical_json_bytes(document) + b"\n"
    ):
        _fail("original framework journal document changed")
    from literate_ai.adapters import (
        project_layout_framework_source_controls as controls,
    )

    if not native._names(journal) <= {
        "intent.json",
        *_journal_directories(intent["schema"]),
        *_MARKERS,
        # int14: the control owner's anchors for recorded Components only.
        *controls.anchor_names(intent),
        # The source-closure owner's still-dormant reservations (re-proved).
        *_dormant_closure_leaves(root, journal, intent),
    }:
        _fail("framework journal gained unknown data")
    for name, node in intent["journal_directories"].items():
        if list(directory_node(journal / name)) != node:
            _fail("original private framework namespace changed")
    slots = {row["slot"] for row in intent["entries"].values()}
    if (
        not native._names(journal / "before") <= slots
        or not native._names(journal / "after") <= slots
    ):
        _fail("framework journal gained unknown payload slots")
    if not native._names(journal / "directories") <= {
        row["slot"] for row in intent["new_directories"].values()
    }:
        _fail("framework journal gained an unknown directory slot")
    if not native._names(journal / "coordination") <= {
        row["slot"] for row in intent["coordination"].values()
    }:
        _fail("framework journal gained unknown coordination")
    if intent["schema"] == _JOURNAL_V4 and [
        intent["intent_node"],
        intent["intent_security"],
    ] != list(_live_witness(journal / "intent.json")):
        _fail("framework intent is not its owner-issued node")
    for marker in _MARKERS:
        if os.path.lexists(journal / marker):
            marker_witness(journal, intent, marker)
    from literate_ai.adapters import project_layout_framework_source_closure as closing
    from literate_ai.adapters import (
        project_layout_framework_source_controls as controls,
    )

    source_locations = closing.locations(root, journal, intent)
    control_locations = controls.locations(root, journal, intent)
    for coordinate, node in intent["original_directories"].items():
        if (
            list(directory_node(closing.resolve(root, coordinate, source_locations)))
            != node
        ):
            _fail("original framework parent changed")
    for coordinate, row in intent["new_directories"].items():
        live, staged = root / coordinate, journal / "directories" / row["slot"]
        live_exists, staged_exists = os.path.lexists(live), os.path.lexists(staged)
        if live_exists == staged_exists:
            _fail("new framework directory has ambiguous custody")
        actual = live if live_exists else staged
        if list(directory_node(actual)) != row["node"]:
            _fail("new framework directory was replaced")
        allowed = set()
        if live_exists:
            for path in (
                *(entry["destination"] for entry in intent["entries"].values()),
                *intent["new_directories"],
                *intent["coordination"],
            ):
                if path != coordinate and path.startswith(coordinate + "/"):
                    allowed.add(path[len(coordinate) + 1 :].split("/", 1)[0])
        if not native._names(actual) <= allowed:
            _fail("new framework directory gained unrelated data")
    native._coordination_states(root, journal, intent)
    for path, row in intent["source_coordination"].items():
        if not native._coord_matches(
            native._coordination_view(
                control_locations.get(
                    path, closing.resolve(root, path, source_locations)
                )
            ),
            row,
        ):
            _fail("original source coordination inode changed")


def _current(root, journal, intent, lease, namespace):
    for fence in native._FENCES.get():
        fence()
    _guard(root, intent["plan"], lease, namespace)
    filesystem._require_worktree_members(
        root,
        (
            *intent["entries"],
            *(row["destination"] for row in intent["entries"].values()),
            "litai/.literate/.framework-placement-custody",
        ),
    )
    _guard_intent(root, journal, intent)
    _guard(root, intent["plan"], lease, namespace)


def native_security_identity(path):
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity as identity,
    )

    return identity(path)


def _security_shape(value):
    from literate_ai.adapters.project_layout_predecessor import _security_shape

    return _security_shape(value)


def _expected_copy_security(source_security, mode):
    """A fresh copy's required policy: the source's COMPLETE security
    identity (owner, group, ACL / owner, group, control, DACL) at the planned
    mode. Never derived from what the writer happened to produce."""
    if source_security.get("kind") == "posix":
        return {**source_security, "mode": mode}
    return dict(source_security)


def _preserve_copy_security(source, staged, mode):
    """Give the staged fresh copy the source's complete security identity.

    POSIX: owner/group (chown) and every POSIX ACL extended attribute are
    applied from the source, then the WHOLE native identity must equal the
    expected policy. Anything that cannot be reproduced (no privilege to
    chown, unsupported xattrs, an ACL that conflicts with the planned mode,
    or any platform where the policy cannot be applied here, e.g. a
    differing Windows DACL) refuses BEFORE publication: the copy is only in
    the owner's unpublished staging directory.
    """
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    wanted = _expected_copy_security(native_security_identity(source), mode)
    if wanted.get("kind") == "posix":
        current = native_security_identity(staged)
        try:
            if (current["uid"], current["gid"]) != (wanted["uid"], wanted["gid"]):
                os.chown(staged, wanted["uid"], wanted["gid"], follow_symlinks=False)
            for name, value in sorted(wanted["acl"].items()):
                present = native_security_identity(staged)["acl"].get(name)
                if value is None and present is not None:
                    os.removexattr(staged, name, follow_symlinks=False)
                elif value is not None and value != present:
                    os.setxattr(
                        staged, name, bytes.fromhex(value), follow_symlinks=False
                    )
        except (OSError, AttributeError) as exc:
            _fail(
                "framework copy cannot preserve its source's access control "
                f"({type(exc).__name__}); refused before publication"
            )
    if native_security_identity(staged) != wanted:
        _fail(
            "framework copy would change its source's access control; "
            "refused before publication"
        )


def _stage_payload(path, content, mode, wanted):
    from literate_ai.adapters.project_layout_filesystem import (
        DirectoryCreationCustodyError,
        write_secured_copy,
    )

    try:
        node, security = write_secured_copy(path, content, mode, wanted)
    except DirectoryCreationCustodyError:
        raise  # typed custody refusal, never relabelled
    except (OSError, ValueError, AttributeError) as exc:
        _fail(
            "framework copy cannot be created with its required access control "
            f"({type(exc).__name__}: {exc}); refused before publication"
        )
    return node, security


def _creation_witnesses(payload_security, created, coordination, witnessed):
    # Every witness is the CREATING descriptor's/held handle's, recorded by
    # ``_stage`` (payload copies, created directories, fresh coordination);
    # never a path re-capture.
    expected = {
        "directories": {row["slot"] for row in created.values()},
        "coordination": {
            row["slot"] for row in coordination.values() if not row["preexisting"]
        },
    }
    for area, slots in expected.items():
        if set(witnessed[area]) != slots:
            _fail(f"framework {area} creation witness missing")
    return {
        "after": dict(payload_security),
        "directories": dict(witnessed["directories"]),
        "coordination": dict(witnessed["coordination"]),
    }


def _validate_witnesses(intent):
    value = intent["witnesses"]
    expected = {
        "after": {row["slot"] for row in intent["entries"].values()},
        "directories": {row["slot"] for row in intent["new_directories"].values()},
        "coordination": {
            row["slot"]
            for row in intent["coordination"].values()
            if not row["preexisting"]
        },
    }
    if (
        type(value) is not dict
        or set(value) != set(expected)
        or any(
            type(value[name]) is not dict
            or set(value[name]) != slots
            or not all(map(_security_shape, value[name].values()))
            for name, slots in expected.items()
        )
    ):
        _fail("framework creation security witnesses are malformed")


def _successor_attempt(root, destination, bound):
    """Compensated PARTIAL resume (int7): the occupied ACTIVE coordinate is
    admitted ONLY as this owner's OWN rolled-back journal for exactly this
    bound plan, proved by the ONE canonical residue decoder (recorded nodes,
    intent, rolled-back marker, closed membership) and issued as a successor
    step of a retained compensated envelope that preserved the live completed
    metadata placement. The new journal then takes the chain's successor
    coordinate; the earlier evidence is never moved. Anything else is the
    original pending-intent refusal."""
    from literate_ai.adapters.project_layout_rolled_back import next_attempt

    if bound is None or not os.path.lexists(destination / "rolled-back"):
        _fail("original framework intent is already pending")
    identity = bound["plan_identity"]
    _admit_one(root, root / "litai", identity, destination)
    _journal, intent = _decode(root, identity, destination)
    return next_attempt(
        root, "framework", identity, destination, intent["journal_node"], _fail
    )


def _stage(selection, expected, components, lease, namespace, bound=None):
    root, plan = selection.context.root, selection.public_plan
    entries = _entries(plan)
    bound = _bound(bound, plan)
    original, created = _directories(selection, entries)
    destination = journal_path(
        root, expected if bound is None else bound["plan_identity"]
    )
    if os.path.lexists(destination):
        destination = _successor_attempt(root, destination, bound)
    from literate_ai.adapters.project_layout_filesystem import (
        create_witnessed_directory,
        hold_witnessed_staging,
        require_stage_bound,
    )

    # The top stage sits under the SHARED journal parent: the name-filtered
    # shared-parent creating witness (not mkdtemp). The stage and its areas
    # stay HELD by descriptor until the intent is written: every staged write
    # below (payload copies, created directories, coordination, intent) is
    # created RELATIVE TO the held descriptors, never by re-resolving the
    # path; the path is bound to the witnessed nodes before first use and
    # before the journal node is recorded. Released before publication.
    # §7.3 A5 (protecting roots ONLY): the journal coordinate is a V name in
    # the shared ``litai/.literate``; proved before the stage is created.
    _retained_effect(root, (destination,))
    with ExitStack() as held_stage:
        with native._parent_scope(namespace, destination.parent):
            incoming, _held_parent, stage_witnesses = held_stage.enter_context(
                hold_witnessed_staging(
                    destination.parent, ".framework-placement-", _DIRECTORIES
                )
            )
        require_stage_bound(incoming, stage_witnesses)
        payload_security = {}
        for index, (source, row) in enumerate(entries.items()):
            row["slot"] = f"{index:05d}"
            if row["from"] is None:
                row["node"] = None
            else:
                node, content, mode = filesystem._file(root / source)
                if (
                    content != selection.original_contents[source]
                    or filesystem._identity(content) != row["from"]
                    or mode != row["mode"]
                ):
                    _fail("original framework input changed before intent")
                if node != list(selection.observations[source]["stamp"][:3]):
                    _fail("original framework native input changed")
                row["node"] = node
            row["security"] = (
                None if row["from"] is None else native_security_identity(root / source)
            )
            replacement = selection.rewritten_contents[row["destination"]]
            if filesystem._identity(replacement) != row["to"]:
                _fail("original selected replacement changed")
            # A fresh COPY keeps the original's complete access-control policy,
            # applied and witnessed through the CREATING descriptor (never a
            # later path re-capture); a substitute or differing policy refuses
            # before publication.
            row["after_node"], payload_security[row["slot"]] = _stage_payload(
                incoming / "after" / row["slot"],
                replacement,
                row["mode"],
                None
                if row["from"] is None
                else _expected_copy_security(
                    native_security_identity(root / source), row["mode"]
                ),
            )
        witnessed = {"directories": {}, "coordination": {}}
        for row in created.values():
            staged = incoming / "directories" / row["slot"]
            with native._parent_scope(namespace, staged.parent):
                node, security = create_witnessed_directory(staged, row["mode"])
            row["node"] = list(node)
            witnessed["directories"][row["slot"]] = security
        coordination = native._stage_coordination(
            root, incoming, components, witnessed["coordination"]
        )
        # The journal node recorded below must be the WITNESSED stage.
        require_stage_bound(incoming, stage_witnesses)
        intent = {
            "schema": _SCHEMA,
            "bound": bound,
            "plan": plan,
            "entries": entries,
            "original_directories": original,
            "new_directories": created,
            "components": components,
            "coordination": coordination,
            "source_coordination": native._source_coordination(
                root, components, coordination
            ),
            # The HELD stage's creation witnesses, never a path re-capture:
            # a late path substitution cannot be recorded as the journal.
            "journal_node": list(stage_witnesses["."][0]),
            "journal_directories": {
                name: list(stage_witnesses[name][0]) for name in _DIRECTORIES
            },
            "journal_security": {
                ".": stage_witnesses["."][1],
                **{name: stage_witnesses[name][1] for name in _DIRECTORIES},
            },
            # v4: the creation-time security witness of every node the owner
            # creates in its private staging (payload copies, created directories,
            # fresh coordination), taken in that unpublished 0700 staging right
            # after creation; retained residue is admitted only against these.
            "witnesses": _creation_witnesses(
                payload_security, created, coordination, witnessed
            ),
        }
        # Framework closure reservations (the catalog int23 pattern): each
        # closable Component's native-close staging leaf is RESERVED NOW, in
        # the held unpublished stage, BEFORE intent.json, as a dormant
        # top-level leaf holding the exact closure record; the intent binds
        # its creation witness and pending coordinate, so an interrupted
        # close is provable by node (never adopted by its bytes).
        from literate_ai.adapters import (
            project_layout_framework_source_closure as closing,
        )

        reservations = closing.reserve_framework_closures(
            root, intent, components, incoming
        )
        if reservations:
            intent["closure_reservations"] = reservations
        _guard(root, plan, lease, namespace)
        require_current_observed_framework_selection(selection)

        def build(node, security):
            # The intent binds its OWN creating descriptor's witness.
            intent["intent_node"] = node
            intent["intent_security"] = security
            document = {**intent, "identity": canonical_identity(intent).uri}
            encoded = canonical_json_bytes(document) + b"\n"
            if len(encoded) > 16 * 1024 * 1024:
                _fail("framework intent exceeds the original metadata byte bound")
            return encoded

        filesystem._write_witnessed(incoming / "intent.json", build)
        for directory, _, _ in os.walk(incoming, topdown=False):
            filesystem._flush(Path(directory))
    from literate_ai.adapters.exclusive_directory import (
        publish_directory_between_owned_parents_exclusive,
    )

    _retained_effect(
        root,
        (destination,),
        intent=intent,
        journal=destination,
        extra=(incoming.relative_to(root).as_posix(),),
    )
    with native._parent_scope(namespace, destination.parent):
        publish_directory_between_owned_parents_exclusive(
            incoming,
            destination,
            expected_source=tuple(intent["journal_node"]),
            expected_source_parent=tuple(original["litai/.literate"]),
            expected_destination_parent=tuple(original["litai/.literate"]),
        )
    filesystem._flush(destination.parent)
    _current(root, destination, intent, lease, namespace)
    return destination, intent


def apply_framework_authority(
    selection,
    expected,
    *,
    lock_custody=None,
    metadata_journal=None,
    bound=None,
    local_edit_authorization=None,
    consumer_retirement=None,
):
    """Use only actual observed ownership under the original caller's live lease.

    ``lock_custody``/``metadata_journal``: the SAME admission options the
    caller's fresh native read used after the metadata step (F3 journal lock
    custody; no-Git root journal admission). The inner fresh re-read uses
    exactly them, so its plan identity is the reviewed one; nothing else is
    admitted.

    ``bound``: the update composer's bound prospective step
    ``{"plan_identity", "framework_node"}``; required to be exactly this
    native plan under the declared normalization, and names the journal.
    """

    # S6 constraint 2: a predecessor-bound (prospective) selection never
    # applies; only a fresh native selection made after its predecessor.
    from literate_ai.adapters.project_layout_predecessor import refuse_prospective

    refuse_prospective(selection)
    require_original_observed_framework_selection(selection)
    root, plan = selection.context.root, selection.public_plan
    lease = current_layout_lease(root)
    require_layout_lease(lease, root)
    if plan["plan_identity"] != expected:
        _fail("original acknowledged framework plan differs")
    entries = _entries(plan)
    _bound(bound, plan)
    if bound is not None:
        # §7.3 A5 (a RETAINED-SHARED token ONLY): the live Q proof at the
        # apply boundary, before any effect (no-op for every other token).
        _require_retained_token_live(root, bound["framework_node"])
    # P2-local is CONDITIONAL (content §5 b): the mutating owner moves a
    # locally edited file only under the composer's issued authorization for
    # exactly this bound plan and exactly these coordinates; a standalone or
    # unbound apply refuses typed before any write.
    local = {
        source
        for source, row in plan["placements"].items()
        if row["owner"] == "local-edit-framework-file"
    }
    if local:
        from literate_ai.adapters.project_layout_local_edit import (
            require_local_edit_authorization,
        )

        require_local_edit_authorization(
            local_edit_authorization,
            framework_plan_identity=None if bound is None else bound["plan_identity"],
            paths=local,
        )
    elif local_edit_authorization is not None:
        _fail("local edit authorization for a plan without P2-local placements")
    # S1b: a plan with bound successor consumers applies ONLY under the
    # composer's ISSUED, OPEN retirement capability for exactly this root,
    # bound plan and consumer rows (a later content step of the SAME update
    # retires each). A standalone/constructed ``bound`` never suffices.
    consumers = "successor_consumers" in plan

    def _require_retirement(current):
        from literate_ai.adapters.project_layout_successor_consumer import (
            require_consumer_retirement_authorization,
        )

        require_consumer_retirement_authorization(
            consumer_retirement,
            root=root,
            framework_plan_identity=None if bound is None else bound["plan_identity"],
            consumers={
                row["path"]: row["identity"]
                for row in current.get("successor_consumers", ())
            },
        )

    if consumers:
        _require_retirement(plan)
    elif consumer_retirement is not None:
        _fail("consumer retirement authorization for a plan without consumers")
    require_current_observed_framework_selection(selection)
    components = _component_records(selection, entries)
    # Reserving/creating known coordination can alter the source census. Retire
    # the first observer, then reconstruct genuine current ownership inside the
    # same original physical/layout fences. Never renew a decoded selection.
    close_observed_framework_selection(selection)
    with (
        native._operation(root) as namespace,
        native._reserve(root, namespace),
        native._component_fences(root, components, namespace) as source_fences,
    ):
        fresh_plan, selected = read_existing_framework_authority(
            root,
            **(
                {"approved_references": tuple(plan["reference_edits"])}
                if plan["reference_edits"]
                else {}
            ),
            **({} if lock_custody is None else {"lock_custody": lock_custody}),
            **(
                {}
                if metadata_journal is None
                else {"metadata_journal": metadata_journal}
            ),
            **({"successor_consumers": True} if consumers else {}),
        )
        try:
            if fresh_plan["plan_identity"] != expected:
                _fail("framework inputs changed while acquiring producer fences")
            if consumers:
                # Lifetime boundary: still the composer's open scope.
                _require_retirement(fresh_plan)
            require_current_observed_framework_selection(selected)
            _component_records(selected, entries)
            source_fences()
            journal, intent = _stage(
                selected, expected, components, lease, namespace, bound
            )
            for source, row in intent["entries"].items():
                if _state(root, journal, source, row) != "original":
                    _fail("framework inputs changed before publication")
            # All before/after/parent identities are durable. Only native data
            # fences are valid across intentional source/definition replacement.
            close_observed_framework_selection(selected)
            for path, row in intent["new_directories"].items():
                _current(root, journal, intent, lease, namespace)
                _move_directory(
                    root,
                    journal,
                    intent,
                    journal / "directories" / row["slot"],
                    root / path,
                    row["node"],
                    namespace,
                )
            _publish_coordination(root, journal, intent, lease, namespace)
            with native._component_fences(
                root,
                components,
                namespace,
                destinations=True,
                intent=intent,
                journal=journal,
            ) as destination_fences:
                for source, row in intent["entries"].items():
                    _current(root, journal, intent, lease, namespace)
                    source_fences()
                    destination_fences()
                    if _state(root, journal, source, row) != "original":
                        _fail("framework action changed before native publication")
                    if row["from"] is not None:
                        _move(
                            root,
                            journal,
                            intent,
                            root / source,
                            journal / "before" / row["slot"],
                            row,
                            original=True,
                            namespace=namespace,
                        )
                        _current(root, journal, intent, lease, namespace)
                    _move(
                        root,
                        journal,
                        intent,
                        journal / "after" / row["slot"],
                        root / row["destination"],
                        row,
                        original=False,
                        namespace=namespace,
                    )
                _current(root, journal, intent, lease, namespace)
                if any(
                    _state(root, journal, source, row) != "published"
                    for source, row in intent["entries"].items()
                ):
                    _fail("framework action did not publish exactly")
                _verify_catalog_publication(root, plan)
                _current(root, journal, intent, lease, namespace)
                _write_marker(journal, intent, "placed")
                filesystem._flush(journal)
                _current(root, journal, intent, lease, namespace)
        finally:
            close_observed_framework_selection(selected)
    return decode_framework_authority_result(
        {
            "schema": "literate-ai/project-layout-framework-authority-result@1",
            "operation": "apply",
            "plan": plan,
            "journal": str(journal),
            **({} if bound is None else {"bound": _bound(bound, plan)}),
            "writes": True,
            "applied": True,
            "full_containment": False,
            "qualification": False,
            "producer_state": "unclassified",
        }
    )


def _decode(root, expected, journal=None):
    """``journal``: the SAME owner journal at another base (the metadata
    rollback's ``future``); named exactly as ``journal_path`` names it."""
    from literate_ai.adapters.project_layout_rolled_back import (
        is_chain_name,
        require_link,
    )

    canonical = _canonical_name(expected)
    if journal is None:
        journal = journal_path(root, expected)
    elif not is_chain_name(journal.name, canonical):
        _fail("framework journal name binds another plan")
    try:
        intent = json.loads(
            filesystem._file(journal / "intent.json")[1],
            object_pairs_hook=native._unique,
        )
        identity = intent.pop("identity")
        reserved = (
            {"closure_reservations"}
            if intent.get("schema") == _JOURNAL_V4 and "closure_reservations" in intent
            else set()
        )
        if (
            set(intent) - reserved
            != {
                "schema",
                "plan",
                "entries",
                "original_directories",
                "new_directories",
                "components",
                "coordination",
                "source_coordination",
                "journal_node",
                "journal_directories",
                *(("journal_security",) if intent.get("schema") in _WITNESSED else ()),
                *(
                    ("bound", "intent_node", "intent_security", "witnesses")
                    if intent.get("schema") == _JOURNAL_V4
                    else ()
                ),
            }
            or intent["schema"]
            not in (_JOURNAL_V1, _JOURNAL_V2, _JOURNAL_V3, _JOURNAL_V4)
            or canonical_identity(intent).uri != identity
        ):
            _fail("unsupported or changed original framework intent")
        plan = decode_framework_authority_plan(intent["plan"])
        public_entries = _entries(plan)
        bound = _bound(intent.get("bound"), plan)
        if intent["schema"] == _JOURNAL_V4:
            _native_witness((intent["intent_node"], intent["intent_security"]))
            _validate_witnesses(intent)
            if reserved:
                from literate_ai.adapters import (
                    project_layout_framework_source_closure as closing,
                )

                closing.framework_closure_reservations(intent)
        if (
            plan["project"] != str(root)
            or (plan["plan_identity"] if bound is None else bound["plan_identity"])
            != expected
            or set(public_entries) != set(intent["entries"])
        ):
            _fail("framework intent differs from acknowledged project/plan")
        for index, (source, public) in enumerate(public_entries.items()):
            row = intent["entries"][source]
            if (
                type(row) is not dict
                or set(row)
                != {
                    *public,
                    "node",
                    "after_node",
                    "slot",
                    *(("security",) if intent["schema"] in _WITNESSED else ()),
                }
                or any(row[name] != value for name, value in public.items())
                or row["slot"] != f"{index:05d}"
            ):
                _fail("framework intent differs from exact original public actions")
            if row["from"] is None:
                if row["node"] is not None or row.get("security") is not None:
                    _fail("creation cannot acquire an original native source")
            else:
                if intent["schema"] in _WITNESSED and not _security_shape(
                    row["security"]
                ):
                    _fail("framework preimage security witness is malformed")
                native._node(row["node"])
                if stat.S_IMODE(row["node"][2]) != row["mode"]:
                    _fail("framework source native mode differs")
            native._node(row["after_node"])
            if stat.S_IMODE(row["after_node"][2]) != row["mode"]:
                _fail("framework replacement native mode differs")
        native._validate_components(intent["components"], public_entries)
        expected_coordination = native._coordination_coordinates(intent["components"])
        if type(intent["coordination"]) is not dict or set(
            intent["coordination"]
        ) != set(expected_coordination):
            _fail("framework coordination inventory differs from original Components")
        for index, (path, source) in enumerate(expected_coordination.items()):
            row = intent["coordination"][path]
            if (
                type(row) is not dict
                or set(row)
                != {
                    "node",
                    "native_kind",
                    "native_node",
                    "mode",
                    "identity",
                    "size",
                    "slot",
                    "source_path",
                    "preexisting",
                }
                or row["slot"] != f"{index:05d}"
                or row["source_path"] != source
                or type(row["preexisting"]) is not bool
            ):
                _fail("framework coordination binding changed")
            _validate_coordination(row)
        if type(intent["source_coordination"]) is not dict or set(
            intent["source_coordination"]
        ) != set(expected_coordination.values()):
            _fail("framework original coordination inventory changed")
        for row in intent["source_coordination"].values():
            if type(row) is not dict or set(row) != {
                "node",
                "native_kind",
                "native_node",
                "mode",
                "identity",
                "size",
            }:
                _fail("framework original coordination has unknown fields")
            _validate_coordination(row)
        if intent["schema"] in _WITNESSED and (
            type(intent["journal_security"]) is not dict
            or set(intent["journal_security"])
            != {".", *_journal_directories(intent["schema"])}
            or not all(map(_security_shape, intent["journal_security"].values()))
        ):
            _fail("framework journal security witness is malformed")
        if set(intent["journal_directories"]) != set(
            _journal_directories(intent["schema"])
        ):
            _fail("framework private namespace inventory changed")
        native._node(intent["journal_node"], directory=True)
        for row in intent["journal_directories"].values():
            native._node(row, directory=True)
        required_parents = {".", "litai", "litai/.literate"}
        for source, row in public_entries.items():
            required_parents.update(native._parents(row["destination"]))
            if row["from"] is not None:
                required_parents.update(native._parents(source))
        original, created = intent["original_directories"], intent["new_directories"]
        if (
            type(original) is not dict
            or type(created) is not dict
            or set(original) & set(created)
            or set(original) | set(created) != required_parents
        ):
            _fail("framework parent inventory differs from actual action ancestors")
        for path, node in original.items():
            if path != ".":
                native._relative(path)
            native._node(node, directory=True)
        for index, path in enumerate(
            sorted(created, key=lambda name: (len(Path(name).parts), name))
        ):
            row = created[path]
            native._relative(path)
            if (
                not path.startswith("litai/")
                or type(row) is not dict
                or set(row) != {"mode", "node", "slot"}
                or row["slot"] != f"{index:05d}"
            ):
                _fail("framework created-directory binding changed")
            native._node(row["node"], directory=True)
            native._mode(row["mode"])
            if stat.S_IMODE(row["node"][2]) != row["mode"]:
                _fail("framework created-directory native mode differs")
        # int7: a successor-attempt coordinate is bound to its chain (the
        # previous member's live node) and to its own recorded node.
        require_link(journal, canonical, intent["journal_node"][1], _fail)
        if "retired-source" in intent["journal_directories"]:
            # int14 (DESIGN.md §7.2): successor-declared control journals are
            # verified here, in the ONE canonical decoder, against the
            # framework owner's anchors recorded when their nodes were created.
            from literate_ai.adapters import (
                project_layout_framework_source_controls as controls,
            )

            controls.verify_anchored(root, journal, intent)
        return journal, intent
    except ProjectLayoutPlanError:
        raise
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        # int14: an unavailable/unknown journal coordinate (e.g. an identity
        # that names no journal) is the owner's TYPED conflict, never raw.
        UnsafeFilesystemPathError,
    ) as error:
        raise ProjectLayoutPlanError(
            "framework_transaction_conflict",
            "original framework intent is unavailable or invalid",
        ) from error


def _validate_coordination(row):
    from literate_ai.contracts import ContentIdentity

    native._node(row["node"])
    native._mode(row["mode"])
    if (
        stat.S_IMODE(row["node"][2]) != row["mode"]
        or row["native_kind"] not in {"posix", "nt"}
        or type(row["native_node"]) is not list
        or len(row["native_node"]) != (2 if row["native_kind"] == "posix" else 3)
        or any(type(value) is not int or value < 0 for value in row["native_node"])
        or type(row["size"]) is not int
        or not 0 <= row["size"] <= 1024 * 1024
    ):
        _fail("framework coordination native/byte binding changed")
    ContentIdentity.parse_uri(row["identity"])


def _publish_coordination(root, journal, intent, lease, namespace):
    for path, row in intent["coordination"].items():
        _current(root, journal, intent, lease, namespace)
        if native._coordination_states(root, journal, intent)[path] == "staged":
            source, target = journal / "coordination" / row["slot"], root / path
            with (
                native._parent_scope(namespace, source.parent),
                native._parent_scope(namespace, target.parent),
            ):
                _move(
                    root,
                    journal,
                    intent,
                    source,
                    target,
                    {"node": row["node"], "from": row["identity"], "mode": row["mode"]},
                    original=True,
                    namespace=namespace,
                )
        _current(root, journal, intent, lease, namespace)


def recover_framework_authority(root, expected):
    """Restore exact owned preimages; retain original source/destination controls."""
    root = Path(root).absolute()
    lease = current_layout_lease(root)
    require_layout_lease(lease, root)
    with native._operation(root) as namespace, native._reserve(root, namespace):
        journal, intent = _decode(root, expected)
        _current(root, journal, intent, lease, namespace)
        entries = intent["entries"]
        from literate_ai.adapters.project_layout_framework_source_closure import (
            restore_sources,
        )
        from literate_ai.adapters.project_layout_framework_source_controls import (
            restore_source_controls,
        )

        restore_source_controls(root, journal, intent, lease, namespace)
        restore_sources(root, journal, intent, lease, namespace)
        _current(root, journal, intent, lease, namespace)
        already_original = (
            all(
                _state(root, journal, source, row) == "original"
                for source, row in entries.items()
            )
            if os.path.lexists(journal / "rolled-back")
            else False
        )
        with (
            native._component_fences(root, intent["components"], namespace),
            native._component_fences(
                root,
                intent["components"],
                namespace,
                destinations=True,
                intent=intent,
                journal=journal,
            ),
        ):
            if not already_original:
                from literate_ai.adapters.project_layout_framework_renewal import (
                    recover_framework_renewals,
                )

                recover_framework_renewals(
                    root, expected, journal, intent, lease, namespace
                )
            for source, row in entries.items():
                _state(root, journal, source, row)
            for source, row in sorted(
                entries.items(), key=lambda item: item[1]["slot"], reverse=True
            ):
                _current(root, journal, intent, lease, namespace)
                state = _state(root, journal, source, row)
                if state == "published":
                    _move(
                        root,
                        journal,
                        intent,
                        root / row["destination"],
                        journal / "after" / row["slot"],
                        row,
                        original=False,
                        namespace=namespace,
                    )
                if row["from"] is not None and state != "original":
                    _move(
                        root,
                        journal,
                        intent,
                        journal / "before" / row["slot"],
                        root / source,
                        row,
                        original=True,
                        namespace=namespace,
                    )
        # Destination coordination is never unlinked. It remains the exact inode
        # normal writers opened; ancestors needed by it remain visible scaffolds.
        retained = [row["path"] for row in native._scaffolding(root, journal, intent)]
        for path, row in sorted(
            intent["new_directories"].items(),
            key=lambda item: len(Path(item[0]).parts),
            reverse=True,
        ):
            _current(root, journal, intent, lease, namespace)
            live = root / path
            if path not in retained and os.path.lexists(live):
                if native._names(live):
                    _fail("framework rollback parent contains unrelated data")
                _move_directory(
                    root,
                    journal,
                    intent,
                    live,
                    journal / "directories" / row["slot"],
                    row["node"],
                    namespace,
                )
        for source, row in entries.items():
            if _state(root, journal, source, row) != "original":
                _fail("original framework input was not restored exactly")
        if not os.path.lexists(journal / "rolled-back"):
            # §7.3 (rev5 §1.6): inside the scoped historical recovery the
            # terminal state is recorded in the candidate's progress journal.
            from literate_ai.adapters.project_layout_historical_scope import (
                scoped_terminal,
            )

            if not scoped_terminal("framework", journal):
                _write_marker(journal, intent, "rolled-back")
        filesystem._flush(journal)
        _current(root, journal, intent, lease, namespace)
    return decode_framework_authority_result(
        {
            "schema": "literate-ai/project-layout-framework-authority-result@1",
            "operation": "recover",
            "plan": intent["plan"],
            "journal": str(journal),
            **({} if intent.get("bound") is None else {"bound": intent["bound"]}),
            "writes": True,
            "rolled_back": True,
            "retained_scaffolding": retained,
            "full_containment": False,
            "qualification": False,
        }
    )


def _parent_node(root, journal, intent, path):
    if path == journal:
        return tuple(intent["journal_node"])
    if path.parent == journal and path.name in intent["journal_directories"]:
        return tuple(intent["journal_directories"][path.name])
    coordinate = "." if path == root else path.relative_to(root).as_posix()
    if coordinate in intent["original_directories"]:
        return tuple(intent["original_directories"][coordinate])
    if coordinate in intent["new_directories"]:
        return tuple(intent["new_directories"][coordinate]["node"])
    _fail("native publication parent is not in original durable intent")


def _move(root, journal, intent, source, target, row, *, original, namespace):
    from literate_ai.adapters.exclusive_directory import (
        move_file_between_owned_parents_exclusive,
    )

    expected = (
        row["node"] if original else row["after_node"],
        row["from"] if original else row["to"],
        row["mode"],
    )
    node, content, mode = filesystem._file(source)
    if (node, filesystem._identity(content), mode) != expected:
        _fail("original native publication input changed")
    _retained_effect(root, (source, target), journal=journal, intent=intent)
    with (
        native._parent_scope(namespace, source.parent),
        native._parent_scope(namespace, target.parent),
    ):
        move_file_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(node),
            expected_source_parent=_parent_node(root, journal, intent, source.parent),
            expected_destination_parent=_parent_node(
                root, journal, intent, target.parent
            ),
        )
        if filesystem._file(target) != (node, content, mode):
            _fail("original native publication output changed")
        filesystem._flush(source.parent)
        filesystem._flush(target.parent)


def _move_directory(root, journal, intent, source, target, node, namespace):
    from literate_ai.adapters.exclusive_directory import (
        publish_directory_between_owned_parents_exclusive,
    )

    _retained_effect(root, (source, target), journal=journal, intent=intent)

    with (
        native._parent_scope(namespace, source.parent),
        native._parent_scope(namespace, target.parent),
    ):
        publish_directory_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(node),
            expected_source_parent=_parent_node(root, journal, intent, source.parent),
            expected_destination_parent=_parent_node(
                root, journal, intent, target.parent
            ),
        )
        filesystem._flush(source.parent)
        filesystem._flush(target.parent)


def admit_framework_residue(root, base, expected):
    """Names (relative to ``base``: the placed ``litai`` or the metadata
    journal's ``future``) the metadata rollback may carry as THIS owner's
    retained residue after it ROLLED BACK (G8, design §7.2).

    Only the composer's bound (v4) journal named by ``expected``, decoded by
    the owner's ONE canonical decoder, with the ``rolled-back`` marker. Every
    admitted name is a VALIDATED recorded row (never a walk): the journal and
    its areas (node + recorded ``journal_security``), ``intent.json`` and the
    markers (owner creation witnesses), ``after`` payload slots and emptied
    ``directories`` slots and staged ``coordination`` (recorded node and the
    recorded creation-security ``witnesses``), destination coordination the
    owner published and never unlinks, and created directories retained as
    its scaffolding (recorded node + creation security). Closing membership is
    re-proved after validation: any member not admitted refuses. No journal
    admits nothing.
    """
    from literate_ai.adapters.project_layout_rolled_back import chain, unchained

    root, base = Path(root), Path(base)
    canonical = _canonical_name(expected)
    if unchained(base / ".literate", canonical):
        _fail("framework residue holds a sibling that is not on its attempt chain")
    admitted = set()
    # Every attempt on this plan's chain (int7: a resumed PARTIAL journals at
    # the successor coordinate; earlier attempts stay in place), each by the
    # same canonical decoder.
    members = chain(base / ".literate", canonical)
    if members:
        admitted |= _standalone_renewal_residue(root, base, expected, members[0])
    for index, journal in enumerate(members):
        if (
            index
            and index == len(members) - 1
            and not charged_lexists(journal / "rolled-back")
        ):
            # A resumed chain's ACTIVE successor attempt (never the canonical
            # first one, whose non-rolled-back journal still refuses) is the
            # live operation's own journal, never residue: nothing is
            # admitted for it, so the caller's guard sees its members.
            continue
        admitted |= _admit_one(root, base, expected, journal)
    return admitted


# int17 P2 (Codex: no trust on first use). The renewal owner REGISTERS its
# original standalone residue decoder from its OWN module body while it is
# being imported (``register_standalone_residue``); the function object and
# its code are fixed there, never baselined at a callback. A registration from
# anywhere else, a second registration, or a decoder that is not the owner
# module's own top-level function refuses typed. Every use re-proves that the
# owner module still exposes exactly the registered function and code.
_STANDALONE_OWNER = "literate_ai.adapters.project_layout_framework_renewal"
_STANDALONE_NAME = "rolled_back_standalone_renewal_residue"
_STANDALONE_PINS: dict = {}


def register_standalone_residue(function):
    frame = sys._getframe(1)
    owner = sys.modules.get(_STANDALONE_OWNER)
    if (
        _STANDALONE_PINS
        or owner is None
        or frame.f_code.co_name != "<module>"
        or frame.f_globals is not vars(owner)
        or type(function) is not types.FunctionType
        or vars(owner).get(_STANDALONE_NAME) is not function
        or function.__module__ != _STANDALONE_OWNER
        or function.__qualname__ != _STANDALONE_NAME
        or function.__code__.co_filename != owner.__file__
    ):
        _fail("original standalone renewal residue decoder changed")
    _STANDALONE_PINS["residue"] = (function, function.__code__)


def _standalone_owner():
    """The framework RENEWAL owner's registered standalone residue decoder,
    re-proved (registered function object and code, still the owner module's
    attribute) on every use. Importing the owner registers it."""
    import importlib

    owner = importlib.import_module(_STANDALONE_OWNER)
    pinned = _STANDALONE_PINS.get("residue")
    if (
        pinned is None
        or vars(owner).get(_STANDALONE_NAME) is not pinned[0]
        or pinned[0].__code__ is not pinned[1]
    ):
        _fail("original standalone renewal residue decoder changed")
    return pinned[0]


# int21 (G): the renewal owner REGISTERS its read-only completed-renewal
# projection and that projection's sealed read-closure checker from its OWN
# module body while it is imported (same no-trust-on-first-use rule as
# ``register_standalone_residue``). Every use re-proves the function (object,
# code, defaults) and the checker (object, code, closure cells and their
# contents), then RUNS the pinned checker itself before handing them out.
_PROJECTION_NAME = "completed_renewal_projection"
_PROJECTION_CHECKER = "_projection_bindings"
_PROJECTION_PINS: dict = {}


def _projection_pin(function, checker):
    cells = checker.__closure__ or ()
    return (
        function,
        function.__code__,
        function.__defaults__,
        function.__kwdefaults__,
        checker,
        checker.__code__,
        checker.__closure__,
        tuple(cell.cell_contents for cell in cells),
    )


def register_renewal_projection(function, checker):
    frame = sys._getframe(1)
    owner = sys.modules.get(_STANDALONE_OWNER)
    if (
        _PROJECTION_PINS
        or owner is None
        or frame.f_code.co_name != "<module>"
        or frame.f_globals is not vars(owner)
        or type(function) is not types.FunctionType
        or type(checker) is not types.FunctionType
        or vars(owner).get(_PROJECTION_NAME) is not function
        or vars(owner).get(_PROJECTION_CHECKER) is not checker
        or function.__module__ != _STANDALONE_OWNER
        or function.__qualname__ != _PROJECTION_NAME
        or function.__code__.co_filename != owner.__file__
        or checker.__code__.co_filename != owner.__file__
        or checker.__qualname__ != "_bind_projection_reader.<locals>.check"
    ):
        _fail("original renewal projection changed")
    _PROJECTION_PINS["projection"] = _projection_pin(function, checker)


def _renewal_projection_owner():
    """The renewal owner's registered projection and checker, re-proved on
    every use and the pinned checker run; importing the owner registers."""
    import importlib

    owner = importlib.import_module(_STANDALONE_OWNER)
    pinned = _PROJECTION_PINS.get("projection")
    if (
        pinned is None
        or vars(owner).get(_PROJECTION_NAME) is not pinned[0]
        or vars(owner).get(_PROJECTION_CHECKER) is not pinned[4]
        or _projection_pin(pinned[0], pinned[4]) != pinned
        or any(
            live is not held
            for live, held in zip(
                _projection_pin(pinned[0], pinned[4])[7], pinned[7], strict=True
            )
        )
    ):
        _fail("original renewal projection changed")
    pinned[4]()
    return pinned[0], pinned[4]


def _renewal_moved_on(root, journal, source, row):
    """int21 (G, DESIGN row 16): DISCOVERY only, never admission. This
    journal's own view of a MOVED action whose placed after-image a later
    normal producer renewal may have replaced: the recorded original in
    ``before``, nothing staged, the retired source coordinate empty, and the
    destination no longer the recorded after-image. Only such an action is
    offered to the renewal owner's projection; every other action keeps this
    owner's own ``_state`` proof and its refusals."""
    if row["from"] is None or row["destination"] == source:
        return False
    return (
        native._matches(
            native._view(journal / "before" / row["slot"]), row, original=True
        )
        and native._view(journal / "after" / row["slot"]) is None
        and not charged_lexists(root / source)
        and not native._matches(
            native._view(root / row["destination"]), row, original=False
        )
    )


def _standalone_renewal_residue(root, base, expected, journal):
    """int17 P2 (Codex-approved owner extension): the STANDALONE (``bound``
    null) renewal journals this placing framework journal F names are THIS
    owner's residue, admitted here ONLY (bound renewals stay admitted only by
    the renewal step's ``admit_renewal_residue``; the partition is
    disjoint). Each is decoded and witness-proved by the renewal owner's
    ORIGINAL decoders at ``base``, ROLLED BACK with its exact closing
    membership. A standalone renewal under a composer-BOUND placing journal
    is cross-partition adoption and refuses typed; a historical unwitnessed
    v1 journal naming F refuses typed in the renewal owner."""
    root, base = Path(root), Path(base)
    moved = None if base == root / "litai" else base
    found = _standalone_owner()(root, expected, moved)
    if not found:
        return set()
    _journal, intent = _decode(root, expected, journal)
    if intent.get("bound") is not None:
        raise ProjectLayoutPlanError(
            "owner_recovery_ambiguous",
            "a standalone renewal names a composer-bound framework journal",
        )
    names = set()
    for renewal, members in found:
        prefix = renewal.relative_to(base).as_posix()
        names |= {prefix} | {f"{prefix}/{name}" for name in members}
    return names


def _admit_one(root, base, expected, journal):
    root, base = Path(root), Path(base)
    journal, intent = _decode(root, expected, journal)
    # int17 P2: the standalone (``bound`` null) v4 journal carries EXACTLY the
    # bound journal's owner-issued witnesses (intent node/security, journal
    # security, creation witnesses), so it is admitted under ITS identity F
    # (the native plan identity ``_decode`` binds); only the unwitnessed
    # v1-v3 journals stay refused.
    if intent["schema"] != _JOURNAL_V4:
        _fail("only a witnessed v4 framework journal is successor residue")
    witnesses, security = intent["witnesses"], intent["journal_security"]

    def same(path, node, recorded, *, directory):
        if (
            directory and list(directory_node(path)) != node
        ) or native_security_identity(path) != recorded:
            _fail(f"framework residue is not its recorded node: {path.name}")

    same(journal, intent["journal_node"], security["."], directory=True)
    if [intent["intent_node"], intent["intent_security"]] != list(
        _live_witness(journal / "intent.json")
    ) or filesystem._file(journal / "intent.json")[1] != canonical_json_bytes(
        {**intent, "identity": canonical_identity(intent).uri}
    ) + b"\n":
        _fail("framework residue intent is not its owner-issued node")
    if not charged_lexists(journal / "rolled-back"):
        _fail("framework residue requires the owner's rolled-back journal")
    markers = {name for name in _MARKERS if charged_lexists(journal / name)}
    for marker in markers:
        marker_witness(journal, intent, marker)
    areas = intent["journal_directories"]
    for name, node in areas.items():
        same(journal / name, node, security[name], directory=True)
    # After rollback every preimage is restored and every retired source
    # namespace handed back: those areas are empty.
    if native._names(journal / "before"):
        _fail("framework residue still holds restored inputs")
    admitted = {
        "intent.json",
        *markers,
        *areas,
        *_dormant_closure_leaves(root, journal, intent),
    }
    if native._names(journal / "retired-source"):
        # As the catalog owner (int4): only the closing owner's validated
        # source-closure RECORDS, every source restored; else refused below.
        # THIS journal's closing owner is the framework source-closure owner
        # (``framework-component-source-closure`` records at its own
        # ``_paths``); the catalog closing decoder names only
        # ``catalog-placement-`` journals and can never decode them. Its
        # checker ITSELF was bound at this module's trusted initialization
        # (``_restored_source_closure``), never late-imported.
        admitted.update(
            "retired-source/" + name
            for name in _restored_source_closure()(root, journal, intent)
        )
    for row in intent["entries"].values():
        path = journal / "after" / row["slot"]
        if not charged_lexists(path):
            continue
        node, content, mode = filesystem._file(path)
        if (node, filesystem._identity(content), mode) != (
            row["after_node"],
            row["to"],
            row["mode"],
        ) or native_security_identity(path) != witnesses["after"][row["slot"]]:
            _fail("framework residue payload is not its recorded node")
        admitted.add("after/" + row["slot"])
    for row in intent["new_directories"].values():
        path = journal / "directories" / row["slot"]
        if not charged_lexists(path):
            continue
        same(path, row["node"], witnesses["directories"][row["slot"]], directory=True)
        if native._names(path):
            _fail("framework residue directory slot holds data")
        admitted.add("directories/" + row["slot"])
    for row in intent["coordination"].values():
        path = journal / "coordination" / row["slot"]
        if row["preexisting"] or not charged_lexists(path):
            continue
        if not native._coord_matches(native._coordination_view(path), row):
            _fail("framework residue coordination slot is not its recorded inode")
        same(path, None, witnesses["coordination"][row["slot"]], directory=False)
        admitted.add("coordination/" + row["slot"])

    def local(path):
        if not path.startswith("litai/"):
            _fail("framework residue outside the contained directory")
        return path.removeprefix("litai/")

    retained = set()
    for path, row in intent["coordination"].items():
        live = base / local(path)
        if row["preexisting"] or not charged_lexists(live):
            continue
        if not native._coord_matches(native._coordination_view(live), row):
            _fail("framework residue coordination is not its recorded inode")
        same(live, None, witnesses["coordination"][row["slot"]], directory=False)
        retained.add(local(path))
    for path, row in sorted(
        intent["new_directories"].items(),
        key=lambda item: len(Path(item[0]).parts),
        reverse=True,
    ):
        live = base / local(path)
        if not charged_lexists(live):
            continue
        same(live, row["node"], witnesses["directories"][row["slot"]], directory=True)
        if not {f"{local(path)}/{name}" for name in native._names(live)} <= retained:
            _fail("framework residue scaffold contains unrecorded data")
        retained.add(local(path))
    # CLOSING membership: the journal holds exactly the validated names.
    # Actual membership ONLY (no expected name is unioned in), so a validated
    # member that disappears before this boundary is detected.
    prefix = journal.relative_to(base).as_posix()
    # int13: this intent's recorded-Component control journals (sibling
    # ``.literate/framework-source-controls-<intent/component digest>``) are
    # THIS owner's retained residue only once every control is restored; the
    # control owner's ONE canonical decoder, bound at this module's trusted
    # initialization (never late-imported), admits their exact names and
    # (int14) the owner anchors in this journal that they were decoded against.
    controls = _restored_controls()(root, base, intent, journal)
    admitted |= {
        name[len(prefix) + 1 :]
        for name in controls
        if name.startswith(prefix + "/") and "/" not in name[len(prefix) + 1 :]
    }
    present = set(native._names(journal)) | {
        f"{area}/{name}" for area in areas for name in native._names(journal / area)
    }
    if present != admitted:
        _fail("framework residue journal holds an unrecorded member")
    return {prefix} | {f"{prefix}/{name}" for name in admitted} | retained | controls


_PREFIX = "framework-placement-"


def completed_framework_prefix(root):
    """int8 PARTIAL prefix: THIS owner's COMPLETED (``placed``, never rolled
    back) framework journal left by a prior development ladder after the
    metadata placement, proved by the ONE canonical decoder (``_decode`` under
    the identity the journal binds, chain-checked), the owner-issued ``placed``
    marker witness, every action ``published`` (``_state``: the recorded
    after-image node at its destination, the recorded original in ``before``),
    and the journal's CLOSING membership (no other member). ``None`` when no
    such journal exists; two candidates, or any other shape, refuse typed.

    int21 (G, DESIGN row 16): an action a later normal producer renewal
    COMPLETED is admitted ONLY through the renewal owner's registered,
    sealed, read-only projection (``completed_renewal_projection``); this
    journal still proves the recorded original in ``before`` (node, bytes,
    security) and the retired source. Its custody row keeps this journal's
    original (``node``/``from``) and reports the renewal's after-image
    (``to``/``mode``/``after_node``), as an ordered continuation; the renewal
    journal's names join ``journal_names``.

    Returns plain custody: the bound plan identity, the intent identity, the
    journal coordinate relative to ``litai``, every replaced or created
    destination ``{path: {node, from, to, mode, after_node}}`` and the exact
    ``litai``-relative names the journal and its created directories occupy."""
    root = Path(root)
    literate = root / "litai" / ".literate"
    if not os.path.lexists(literate):
        return None
    # A4 (§7.3): a protecting U's exact Q rows are never this owner's.
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    candidates = [
        literate / name
        for name in sorted(os.listdir(literate))
        if name.startswith(_PREFIX)
        and not retained_excluded(literate / name)
        and not os.path.lexists(literate / name / "rolled-back")
    ]
    if not candidates:
        return None
    if len(candidates) != 1:
        _fail("more than one completed framework journal; recover first")
    journal = candidates[0]
    try:
        recorded = json.loads(filesystem._file(journal / "intent.json")[1])
        bound = recorded.get("bound")
        expected = (
            bound["plan_identity"]
            if bound is not None
            else recorded["plan"]["plan_identity"]
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ProjectLayoutPlanError(
            "framework_transaction_conflict",
            "completed framework journal is unreadable",
        ) from error
    if type(expected) is not str:
        _fail("completed framework journal identity is invalid")
    decoded, intent = _decode(root, expected, journal)
    if decoded != journal or journal_path(root, expected) != journal:
        _fail("completed framework journal is not its chain's active member")
    if intent["schema"] != _JOURNAL_V4:
        _fail("only a witnessed v4 framework journal is a completed prefix")
    if [intent["intent_node"], intent["intent_security"]] != list(
        _live_witness(journal / "intent.json")
    ) or filesystem._file(journal / "intent.json")[1] != canonical_json_bytes(
        {**intent, "identity": canonical_identity(intent).uri}
    ) + b"\n":
        _fail("completed framework intent is not its owner-issued node")
    witnesses, security = intent["witnesses"], intent["journal_security"]

    def same(path, node, recorded, *, directory):
        # The SAME canonical native matcher as ``_admit_one``: recorded node
        # (directories) AND the recorded creation security (owner, mode,
        # ACL/DACL); a changed policy refuses, never re-baselined.
        if (
            directory and list(directory_node(path)) != node
        ) or native_security_identity(path) != recorded:
            _fail(f"completed framework record is not its recorded node: {path.name}")

    same(journal, intent["journal_node"], security["."], directory=True)
    marker_witness(journal, intent, "placed")
    areas = intent["journal_directories"]
    for name, node in areas.items():
        same(journal / name, node, security[name], directory=True)
    for name in ("after", "directories", "coordination", "retired-source"):
        if name in areas and native._names(journal / name):
            _fail(f"completed framework journal area holds data: {name}")
    # Still-DORMANT closure reservations (no native close began) belong to a
    # completed prefix; a reservation that moved on is closing state and
    # stays outside ``admitted`` (refused below).
    admitted = {
        "intent.json",
        "placed",
        *areas,
        *_dormant_closure_leaves(root, journal, intent),
    }
    # int14: a journal holding ANY control-owner record (anchor, closed record or
    # staging: a native close began) is never a completed prefix; those names
    # stay outside ``admitted`` so the closing membership below refuses typed.
    replaced = {}
    moved_on = {
        source
        for source, row in intent["entries"].items()
        if _renewal_moved_on(root, journal, source, row)
    }
    projected, renewal_names = {}, set()
    if moved_on:
        project, check = _renewal_projection_owner()
        projected, renewal_names = project(root, expected, intent, witnesses)
        check()
    if not set(projected) <= moved_on:
        _fail("framework renewal projects an action that was not renewed")
    for source, row in intent["entries"].items():
        renewed = projected.get(source)
        if renewed is not None:
            same(
                journal / "before" / row["slot"], None, row["security"], directory=False
            )
            admitted.add("before/" + row["slot"])
            replaced[row["destination"]] = {
                "source": source,
                "node": row["node"],
                "from": row["from"],
                "to": renewed["to"],
                "mode": renewed["after_mode"],
                "after_node": renewed["after_node"],
            }
            continue
        if _state(root, journal, source, row) != "published":
            _fail(f"completed framework action is not published: {source}")
        same(
            root / row["destination"],
            None,
            witnesses["after"][row["slot"]],
            directory=False,
        )
        if row["from"] is not None:
            same(
                journal / "before" / row["slot"], None, row["security"], directory=False
            )
            admitted.add("before/" + row["slot"])
        replaced[row["destination"]] = {
            "source": source,
            "node": row["node"],
            "from": row["from"],
            "to": row["to"],
            "mode": row["mode"],
            "after_node": row["after_node"],
        }
    present = set(native._names(journal)) | {
        f"{area}/{name}" for area in areas for name in native._names(journal / area)
    }
    if present != admitted:
        _fail("completed framework journal holds an unrecorded member")
    created = {}
    for path, row in intent["new_directories"].items():
        same(
            root / path,
            row["node"],
            witnesses["directories"][row["slot"]],
            directory=True,
        )
        created[path] = row["node"]
    coordination = []
    for path, row in intent["coordination"].items():
        if row["preexisting"]:
            continue
        if not path.startswith("litai/") or not native._coord_matches(
            native._coordination_view(root / path), row
        ):
            _fail(f"completed framework coordination changed: {path}")
        same(root / path, None, witnesses["coordination"][row["slot"]], directory=False)
        coordination.append(path)
    prefix = journal.relative_to(root / "litai").as_posix()
    return {
        "plan_identity": expected,
        "coordination": sorted(coordination),
        "journal_identity": canonical_identity(intent).uri,
        "journal": prefix,
        "journal_names": sorted(
            {prefix} | {f"{prefix}/{name}" for name in admitted} | renewal_names
        ),
        "replaced": replaced,
        "created_directories": created,
        "public_plan": intent["plan"],
    }


_CONTROL_RECORD = "source-controls-"


def _close_evidence(journal):
    """Names only (never a grant): the control-owner records directly in the
    journal and every member of its ``retired-source`` area."""
    controls = sorted(
        name for name in native._names(journal) if name.startswith(_CONTROL_RECORD)
    )
    area = journal / "retired-source"
    retired = sorted(native._names(area)) if os.path.lexists(area) else []
    return controls, retired


def close_evidence(journal):
    """Names only (never a grant): whether ``journal`` carries ANY original
    closing-owner state (control-owner records; ``retired-source`` members).
    Recovered (rolled-back) journals keep theirs as residue/evidence."""
    return any(_close_evidence(journal))


def framework_journal_custody(root, journal, *, live=True):
    """int15: ONE framework journal (live, or rolled back by its owner's
    recovery; at ``litai/.literate`` or, ``live=False``, the metadata
    rollback's ``future``) decoded by the canonical ``_decode`` under the
    identity it BINDS (``bound.plan_identity`` when composer-bound, else the
    native plan identity) with its closing state decoded by BOTH original
    closing owners: control-owner names must be THIS intent's
    ``anchor_names`` (``_decode`` verifies each anchor/staging/published
    journal), and a non-empty ``retired-source`` is decoded by the
    source-closure owner's ``records`` (live base only; at ``future`` the
    metadata rollback's residue decoders own it). A ``rolled-back`` marker
    must be the owner-issued witness. Plain custody; refuses typed."""
    root, journal = Path(root), Path(journal)
    try:
        present, retired = _close_evidence(journal)
        recorded = json.loads(filesystem._file(journal / "intent.json")[1])
        bound = recorded.get("bound")
        expected = (
            bound["plan_identity"]
            if bound is not None
            else recorded["plan"]["plan_identity"]
        )
    except ProjectLayoutPlanError:
        raise  # the bounded reader's own typed refusal, unchanged
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ProjectLayoutPlanError(
            "framework_transaction_conflict",
            "framework journal is unreadable",
        ) from error
    if type(expected) is not str:
        _fail("framework journal identity is invalid")
    decoded, intent = _decode(root, expected, journal)
    # The owner's canonical document check (``_guard_intent``): the intent's
    # identity binds its exact canonical bytes, so a document whose bytes no
    # longer encode it refuses with THIS owner's typed code before any
    # composer classification (never reaches the placing preflight).
    document = {**intent, "identity": canonical_identity(intent).uri}
    if (
        filesystem._file(journal / "intent.json")[1]
        != canonical_json_bytes(document) + b"\n"
    ):
        _fail("original framework journal document changed")
    rolled_back = os.path.lexists(journal / "rolled-back")
    if rolled_back:
        marker_witness(journal, intent, "rolled-back")
    elif live and (decoded != journal or journal_path(root, expected) != journal):
        _fail("live framework journal is not its chain's active member")
    if present:
        from literate_ai.adapters import (
            project_layout_framework_source_controls as owner,
        )

        if not set(present) <= owner.anchor_names(intent):
            _fail("framework journal holds an unrecorded control-owner member")
    if retired and live:
        from literate_ai.adapters import (
            project_layout_framework_source_closure as closing,
        )

        closing.records(root, journal, intent)
    return {
        "plan_identity": expected,
        "native_plan_identity": intent["plan"]["plan_identity"],
        # int19 (F-1): the placing schema as the canonical ``_decode`` above
        # accepted it (read-only; never re-read from the raw bytes).
        "schema": intent["schema"],
        "bound": intent.get("bound") is not None,
        "journal_identity": canonical_identity(intent).uri,
        "journal": journal,
        "framework_node": intent["plan"]["framework_node"],
        "native_close": bool(present or retired),
        "rolled_back": rolled_back,
        "records": [*present, *(f"retired-source/{name}" for name in retired)],
    }


def native_close_started(root, *, decode_always=False):
    """int15 (DESIGN.md row 16, §7.3): THIS owner's ONE live (never rolled
    back) framework journal and whether a native close BEGAN in it, from both
    original closing owners' states (recorded-converter source controls:
    staging, anchor, published control journal, closed record; genuine
    source-namespace retirement: pending staging, closure record, archived
    root), decoded by ``framework_journal_custody``.

    ``None`` when there is no live framework journal, or (unless
    ``decode_always``) when it holds no closing evidence at all: the row-16
    PARTIAL continuation (placed framework, nothing closed) is never decoded
    here. Two live journals refuse typed; never a PARTIAL view."""
    root = Path(root).absolute()
    literate = root / "litai" / ".literate"
    if not os.path.lexists(literate):
        return None
    try:
        # The owners' BUDGETED scan (safe directory, explicit entry limit).
        live = [
            literate / name
            for name in sorted(native._names(literate))
            if name.startswith(_PREFIX)
            and not os.path.lexists(literate / name / "rolled-back")
        ]
        started = [journal for journal in live if close_evidence(journal)]
    except (OSError, UnsafeFilesystemPathError) as error:
        raise ProjectLayoutPlanError(
            "framework_transaction_conflict",
            "framework journal coordinate is unreadable",
        ) from error
    if not live or (not started and not decode_always):
        return None
    if len(live) != 1:
        _fail("more than one live framework journal; recover first")
    custody = framework_journal_custody(root, live[0])
    return {
        **custody,
        "journal": live[0].relative_to(root / "litai").as_posix(),
    }


def _bind_restored_closure_records():
    from literate_ai.adapters.component_namespace_closing import (
        bind_restored_closure_consumer,
    )

    return bind_restored_closure_consumer(
        (sys.modules[__name__], "_restored_closure_records"),
        _fail,
    )


_restored_closure_records = _bind_restored_closure_records()
del _bind_restored_closure_records


def _bind_restored_controls():
    from literate_ai.adapters import project_layout_framework_source_controls as owner

    checker = vars(owner)["admit_restored_controls"]
    code = checker.__code__

    def restored_controls():
        if (
            sys.modules.get(owner.__name__) is not owner
            or vars(owner).get("admit_restored_controls") is not checker
            or checker.__code__ is not code
            or vars(sys.modules[__name__]).get("_restored_controls")
            is not restored_controls
        ):
            _fail("original source control residue decoder changed")
        return checker

    return restored_controls


_restored_controls = _bind_restored_controls()
del _bind_restored_controls


def _bind_restored_source_closure():
    from literate_ai.adapters import project_layout_framework_source_closure as owner

    checker = vars(owner)["restored_closure_records"]
    code = checker.__code__

    def restored_source_closure():
        if (
            sys.modules.get(owner.__name__) is not owner
            or vars(owner).get("restored_closure_records") is not checker
            or checker.__code__ is not code
            or vars(sys.modules[__name__]).get("_restored_source_closure")
            is not restored_source_closure
        ):
            _fail("original source closure residue decoder changed")
        return checker

    return restored_source_closure


_restored_source_closure = _bind_restored_source_closure()
del _bind_restored_source_closure


# int17: register the ORIGINAL residue decoder with the metadata owner from
# THIS module body (never baselined at a callback).
__import__(
    "literate_ai.adapters.project_layout_migration", fromlist=["_"]
).register_successor_residue("framework", admit_framework_residue)

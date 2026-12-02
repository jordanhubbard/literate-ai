"""Strict inert existing-framework plan codec; never reconstructs live owners."""

from __future__ import annotations

import json
import stat
import unicodedata

from literate_ai._filesystem import is_stat_identity_value
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import (
    ContentIdentity,
    ContractValidationError,
    canonical_identity,
)
from literate_ai.contracts.paths import canonical_relative_posix_path

SCHEMA = "literate-ai/project-layout-framework-authority@1"
ACTION_GROUPS = (
    "placements",
    "owned_placements",
    "resident_edits",
    "reference_edits",
    "delegate_edits",
    "owned_creations",
)


def _fail(message):
    raise ProjectLayoutPlanError("framework_plan_invalid", message)


def decode_framework_authority_plan(value):
    """Return a detached, strictly bounded JSON plan; provide no owner/grant."""

    def fields(row, expected):
        if type(row) is not dict or set(row) != set(expected):
            _fail("unknown or missing framework plan field")

    def text(value):
        if type(value) is not str or not value or len(value.encode()) > 4096:
            _fail("bounded nonempty public text required")
        if any(ord(char) < 32 for char in value):
            _fail("public text has control characters")

    # The decode boundary's ONE error contract: a malformed coordinate or
    # content identity is a typed plan refusal, never a leaked contract error.
    def path(value):
        text(value)
        try:
            canonical_relative_posix_path(value, label="public framework coordinate")
        except ValueError as error:
            _fail(str(error))

    def identity(value):
        text(value)
        try:
            ContentIdentity.parse_uri(value)
        except ContractValidationError as error:
            _fail(str(error))

    fields(
        value,
        (
            "schema",
            "mode",
            "transaction_mode",
            "project",
            "project_id",
            "framework_directory",
            "inventory_identity",
            "resource_selection_identity",
            "root_node",
            "framework_node",
            "git_state",
            "framework_git_state",
            *ACTION_GROUPS,
            "required_owners",
            # S1b: present only when non-empty (composed update only).
            *(
                ("successor_consumers",)
                if type(value) is dict and "successor_consumers" in value
                else ()
            ),
            "renewal",
            "applicable",
            "writes",
            "full_containment",
            "plan_identity",
        ),
    )
    if (
        value["schema"] != SCHEMA
        or value["mode"] != "read-only"
        or value["transaction_mode"] != "existing-framework-authority"
        or value["framework_directory"] != "litai"
        or value["writes"] is not False
        or value["full_containment"] is not False
        or type(value["applicable"]) is not bool
    ):
        _fail("unsupported framework mode/version or effect claim")
    for name in ("project", "project_id"):
        text(value[name])
    for name in ("inventory_identity", "resource_selection_identity", "plan_identity"):
        identity(value[name])
    for name in ("root_node", "framework_node"):
        node = value[name]
        if name == "framework_node" and type(node) is dict:
            # S6 prospective plan: the framework directory a predecessor
            # CREATES has only a planned token, never a native identity.
            # Such a plan decodes for comparison but never applies.
            if set(node) == RETAINED_TOKEN_KEYS:
                # §7.3 A5 (protecting roots ONLY): the RETAINED-SHARED Q
                # node of the framework directory the metadata owner writes
                # beneath (never created); bound only when present.
                require_retained_token(node)
                continue
            if (
                set(node) != {"planned", "mode"}
                or type(node["mode"]) is not int
                or not 0 <= node["mode"] <= 0o7777
            ):
                _fail("exact planned framework directory token required")
            identity(node["planned"])
            continue
        if (
            type(node) is not list
            or len(node) != 3
            or not all(is_stat_identity_value(part) for part in node)
        ):
            _fail("exact lossless original native identity required")
        if type(node[2]) is not int or not stat.S_ISDIR(node[2]):
            _fail("original native directory mode required")
    for name in ("git_state", "framework_git_state"):
        if value[name] is not None:
            fields(value[name], ("head", "index"))
            identity(value[name]["head"])
            identity(value[name]["index"])
    sources, destinations, edits = set(), set(), set()
    count = 0
    for group in ACTION_GROUPS:
        rows = value[group]
        if type(rows) is not dict or len(rows) > 8192:
            _fail("bounded plain action map required")
        for coordinate, row in rows.items():
            count += 1
            if count > 8192:
                _fail("combined action bound exceeded")
            path(coordinate)
            moving = group in {"placements", "owned_placements"}
            fields(
                row,
                (
                    "from",
                    "to",
                    "mode",
                    "logical",
                    "source_proof",
                    "resource_identity",
                    "owner",
                    "projection",
                    "projection_identity",
                    *(
                        ("reference_change",)
                        if type(row) is dict
                        and row.get("owner")
                        in {
                            "resident-release-policy-reference",
                            "approved-application-reference",
                        }
                        else ()
                    ),
                    *(("destination",) if moving else ()),
                ),
            )
            creating = group == "owned_creations"
            if creating:
                if (
                    row["from"] is not None
                    or row["logical"]
                    not in {".gitignore", "scripts/_bootstrap_processes.py"}
                    or coordinate != "litai/" + row["logical"]
                    or row["owner"] != "original-finite-creation"
                    or row["projection"] != "finite-resource-creation"
                    or row["mode"] != 0o644
                    or row["resource_identity"] != value["resource_selection_identity"]
                ):
                    _fail("unknown finite creation shape or coordinate")
                identity(row["source_proof"])
            else:
                identity(row["from"])
            identity(row["to"])
            identity(row["projection_identity"])
            path(row["logical"])
            if type(row["mode"]) is not int or not 0 <= row["mode"] <= 0o7777:
                _fail("original native mode required")
            if creating:
                pass  # Strict inert creation shape above; never a live absence grant.
            elif row["owner"] == "initialized-file":
                identity(row["source_proof"])
                identity(row["resource_identity"])
                if row["projection"] not in {
                    "original-bytes",
                    "finite-template",
                    "legacy-delegate",
                    "reviewed-bootstrap",
                }:
                    _fail("unknown initialized projection")
            elif row["owner"] == "recorded-converter-file":
                if (
                    group != "placements"
                    or row["logical"]
                    not in {
                        "components/legacy-project-wrapper/component.md",
                        "skills/specification-to-source/legacy-project-shim/SKILL.md",
                        "flavors/legacy-project-shim/flavor.md",
                        "flavors/legacy-project-shim/openspec/spec.md",
                        "workflows/legacy-adoption/workflow.md",
                        "routing/legacy-adoption.json",
                        "litai.harness.mk",
                    }
                    or coordinate != row["logical"]
                    or row["destination"] != "litai/" + coordinate
                    or row["resource_identity"] != value["resource_selection_identity"]
                ):
                    _fail("recorded converter cannot impersonate other actions")
                identity(row["source_proof"])
            elif row["owner"] == "local-edit-framework-file":
                # P2-local: exact current bytes, old coordinate -> litai/.
                if (
                    group != "placements"
                    or coordinate.startswith("litai/")
                    or row["destination"] != "litai/" + coordinate
                    or row["logical"] != coordinate
                    or row["projection"] != "original-bytes"
                    or row["from"] != row["to"]
                    or row["resource_identity"] != value["resource_selection_identity"]
                ):
                    _fail("P2-local placement cannot impersonate other actions")
                identity(row["source_proof"])
                identity(row["resource_identity"])
            elif row["owner"] == "original-component-producer":
                if (
                    group != "placements"
                    or coordinate.startswith("litai/")
                    or row["destination"] != "litai/" + coordinate
                    or row["logical"] != coordinate
                    or row["projection"] != "original-bytes"
                    or row["from"] != row["to"]
                    or row["resource_identity"] != value["resource_selection_identity"]
                ):
                    _fail(
                        "original Component producer cannot impersonate other actions"
                    )
                identity(row["source_proof"])
                identity(row["resource_identity"])
            elif row["owner"] == "resident-release-policy-reference":
                change = row["reference_change"]
                fields(change, ("pointer", "from", "to"))
                path(change["from"])
                path(change["to"])
                ledger = value["placements"].get(change["from"])
                if ledger is None:
                    ledger = value["owned_placements"].get(change["from"])
                if (
                    group != "reference_edits"
                    or coordinate != "litai/literate.release.json"
                    or row["logical"] != "literate.release.json"
                    or row["projection"] != "release-policy-ledger-coordinate"
                    or row["source_proof"] is not None
                    or row["resource_identity"] != value["resource_selection_identity"]
                    or change["pointer"] != "/contributions/roadmap_goal_manifest"
                    or change["to"] != "litai/" + change["from"]
                    or type(ledger) is not dict
                    or ledger.get("destination") != change["to"]
                    or row["from"] == row["to"]
                ):
                    _fail("resident policy cannot impersonate another reference owner")
                expected = canonical_identity(
                    {
                        "domain": "resident-release-policy-reference-v1",
                        "policy": coordinate,
                        "from": row["from"],
                        "to": row["to"],
                        "change": change,
                        "resources": row["resource_identity"],
                    }
                ).uri
                if row["projection_identity"] != expected:
                    _fail("resident policy projection identity changed")
            elif row["owner"] == "approved-application-reference":
                changes = row["reference_change"]
                if (
                    group != "reference_edits"
                    or not coordinate.endswith((".md", ".mdc"))
                    or coordinate.startswith("litai/")
                    or row["logical"] != coordinate
                    or row["projection"] != "reviewed-link-rewrite"
                    or row["source_proof"] is not None
                    or row["resource_identity"] != value["resource_selection_identity"]
                    or row["from"] == row["to"]
                    or type(changes) is not list
                    or not changes
                    or len(changes) > 8192
                ):
                    _fail("application reference cannot impersonate another owner")
                for change in changes:
                    fields(change, ("line", "from", "to"))
                    if (
                        type(change["line"]) is not int
                        or change["line"] < 1
                        or type(change["from"]) is not str
                        or type(change["to"]) is not str
                    ):
                        _fail("application reference change shape changed")
                moved = {
                    source: target["destination"]
                    for name in ("placements", "owned_placements")
                    for source, target in value[name].items()
                }
                expected = canonical_identity(
                    {
                        "domain": "approved-application-reference-v1",
                        "document": coordinate,
                        "from": row["from"],
                        "to": row["to"],
                        "changes": changes,
                        "coordinates": moved,
                        "resources": row["resource_identity"],
                    }
                ).uri
                if row["projection_identity"] != expected:
                    _fail("application reference projection identity changed")
            elif row["owner"] == "current-project-definition":
                if (
                    group != "resident_edits"
                    or row["logical"] != "literate.project.json"
                    or row["projection"] != "current-project-definition"
                    or row["source_proof"] is not None
                    or row["resource_identity"] is not None
                ):
                    _fail("project definition cannot impersonate initialized source")
            elif row["owner"] in {
                "initialization-coordinate-transition",
                "framework-base-coordinate-transition",
            }:
                expected = {
                    "initialization-coordinate-transition": (
                        "litai/.literate/initialization-baseline.json",
                        "initialization-coordinates",
                    ),
                    "framework-base-coordinate-transition": (
                        "litai/.literate/update-bases.json",
                        "framework-base-coordinates",
                    ),
                }[row["owner"]]
                if (
                    group != "resident_edits"
                    or coordinate != expected[0]
                    or row["projection"] != expected[1]
                    or row["source_proof"] is not None
                ):
                    _fail("resident original producer coordinate/owner changed")
                identity(row["resource_identity"])
            else:
                _fail("unknown original action owner")
            if moving:
                path(row["destination"])
                if (
                    coordinate == row["destination"]
                    or row["destination"] in destinations
                ):
                    _fail("duplicate/self destination")
                if coordinate in sources:
                    _fail("duplicate original move source")
                sources.add(coordinate)
                destinations.add(row["destination"])
            else:
                if coordinate in edits:
                    _fail("overlapping resident/reference/delegate edit")
                edits.add(coordinate)
            if group == "placements" and (
                row["from"] != row["to"] or row["projection"] != "original-bytes"
            ):
                _fail("immutable catalog cannot transform source bytes")
    if sources & destinations or edits & (sources | destinations):
        _fail("moved source/destination and nonmoving edits overlap")
    if "litai/scripts/_bootstrap_processes.py" in value["owned_creations"]:
        bootstrap = [
            row
            for group in ("placements", "owned_placements")
            for row in value[group].values()
            if row["logical"] == "scripts/bootstrap_litai.py"
            and row["destination"] == "litai/scripts/bootstrap_litai.py"
            and row["projection"] == "reviewed-bootstrap"
        ]
        if len(bootstrap) != 1:
            _fail("helper creation requires exact reviewed bootstrap move")
    paths = sources | destinations | edits
    aliases = {}
    for coordinate in paths:
        alias = unicodedata.normalize("NFC", coordinate.casefold())
        if alias in aliases and aliases[alias] != coordinate:
            _fail("public effect coordinates have portable aliases")
        aliases[alias] = coordinate
    for current in paths:
        parts = current.split("/")
        if any(
            unicodedata.normalize("NFC", "/".join(parts[:index]).casefold()) in aliases
            for index in range(1, len(parts))
        ):
            _fail("file effect coordinates overlap ancestor scopes")
    for name in ("required_owners", "renewal"):
        if type(value[name]) is not list or len(value[name]) > 8192:
            _fail("bounded public requirements required")
    for row in value["required_owners"]:
        fields(row, ("path", "owner", "reason"))
        path(row["path"])
        text(row["owner"])
        text(row["reason"])
    for row in value["renewal"]:
        text(row)
    if "successor_consumers" in value:
        consumers = value["successor_consumers"]
        if type(consumers) is not list or not consumers or len(consumers) > 8192:
            _fail("bounded nonempty successor consumer rows required")
        seen = set()
        for row in consumers:
            fields(row, ("path", "identity", "owner", "reason"))
            path(row["path"])
            identity(row["identity"])
            text(row["reason"])
            if (
                row["owner"] != "original-reference-consumer"
                or row["path"] in seen
                or row["path"].startswith("litai/")
                or any(row["path"] in value[group] for group in ACTION_GROUPS)
                or any(item["path"] == row["path"] for item in value["required_owners"])
            ):
                _fail("successor consumer row is not one unowned resident file")
            seen.add(row["path"])
    if value["applicable"] != (count > 0 and not value["required_owners"]):
        _fail("applicability does not match exact actions/requirements")
    body = {key: item for key, item in value.items() if key != "plan_identity"}
    if canonical_identity(body).uri != value["plan_identity"]:
        _fail("framework plan identity changed")
    return json.loads(json.dumps(value))


RETAINED_TOKEN_KEYS = frozenset({"retained", "node", "mode", "protects"})


def require_retained_token(token) -> dict:
    """The exact RETAINED-SHARED framework directory token (§7.3 A5):
    ``{"retained": <issuing link identity>, "node": [dev, ino, st_mode],
    "mode": <its permission bits>, "protects": d(U)}``. Shape only: the
    consumer re-validates the Q row and the child-set rule live."""
    from literate_ai.contracts import ContentIdentity

    if type(token) is not dict or set(token) != RETAINED_TOKEN_KEYS:
        _fail("exact retained framework directory token required")
    node = token["node"]
    if (
        type(node) is not list
        or len(node) != 3
        or any(type(part) is not int for part in node)
        or not stat.S_ISDIR(node[2])
        or type(token["mode"]) is not int
        or token["mode"] != stat.S_IMODE(node[2])
        or type(token["protects"]) is not str
        or not token["protects"]
    ):
        _fail("exact retained framework directory token required")
    try:
        ContentIdentity.parse_uri(token["retained"])
    except (TypeError, ValueError):
        _fail("exact retained framework directory token required")
    return token


def is_retained_token(token) -> bool:
    return type(token) is dict and set(token) == RETAINED_TOKEN_KEYS


def bound_plan_identity(plan, token):
    """The prospective identity of native ``plan`` under the ONE declared
    normalization: ``framework_node`` -> the predecessor's planned token, the
    canonical plan identity RECOMPUTED (never copied)."""
    plan = decode_framework_authority_plan(plan)
    if type(plan["framework_node"]) is not dict and is_retained_token(token):
        # §7.3 A5: the native plan's framework node IS the retained Q node
        # (the metadata owner placed member-wise beneath it, never replaced
        # it).
        # PURE normalization (decoders, results, recovery use it too): the
        # LIVE Q proof (``require_shared_q_node``) runs at the apply boundary
        # and the A5 proof + child-set rule before every effect.
        require_retained_token(token)
        if plan["framework_node"] != token["node"]:
            _fail("bound retained framework token is not this plan's live node")
    elif type(plan["framework_node"]) is not dict and type(token) is list:
        # PARTIAL continuation: under the metadata owner's APPLIED link the
        # bound token IS the native framework node; the normalization is
        # then the identity, and only for EXACTLY this plan's node.
        if token != plan["framework_node"]:
            _fail("bound native framework token is not this plan's node")
        return plan["plan_identity"]
    elif type(plan["framework_node"]) is dict or type(token) is not dict:
        _fail("bound framework identity needs a native plan and a planned token")
    body = {
        **{key: value for key, value in plan.items() if key != "plan_identity"},
        "framework_node": token,
    }
    identity = canonical_identity(body).uri
    # The reconstructed prospective plan must pass the canonical PUBLIC codec
    # (exact planned framework directory token, every field); no weaker
    # private format.
    decode_framework_authority_plan({**body, "plan_identity": identity})
    return identity

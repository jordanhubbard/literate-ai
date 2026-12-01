"""Provenance-bound canonical catalog replacement authority (S1a).

A project initialized from an earlier framework release can carry an imported
framework catalog item whose recorded bytes the catalog owner must refuse to
relocate (a literal application-root script invocation). The framework later
reviewed layout-independent bytes for that item. This owner admits replacing
the item's bytes with exactly those reviewed bytes, and nothing else:

- Only an item in the REVIEWED set (kind, name, exact file set, exact
  replacement identities) is ever considered. A naked override is never
  authority.
- The item's recorded provenance must be the project's OWN installed
  framework: ``source.project_id`` is the initialization origin's
  distribution, ``source.ref`` is ``git:<lineage node url>@<origin revision>``
  and ``source.project_identity`` is that lineage node's identity at that
  revision: the project's original initializing framework, never the running
  framework's identity.
- The project's current bytes must be exactly the recorded import identities.
- The replacement bytes are the ones the CURRENT installed framework
  distribution packages (``literate_ai/catalog_replacements``, a wheel needs
  no Git), with a packaged provenance record that must name exactly the
  reviewed pins; the source identity is the verified installed origin
  (wheel-embedded for a wheel), read through the framework resource owner.

The admitted replacement is DATA: the catalog owner evaluates its literal
blocker on the replacement bytes and binds the rows into its plan; the content
owner writes them in its one ContentJournal write list with the advanced
provenance; the composer requires both to agree exactly. The parent selection
is never changed.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from literate_ai.adapters.project_layout_observation import observable_state, observed
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import (
    CatalogImportsFile,
    CatalogImportSource,
    ProjectInitializationOrigin,
    RepositoryLineage,
)

KIND = "catalog-replacement"
ORIGIN_PATH = ".literate/initialization-origin.json"

# The reviewed set: (kind, name) -> {framework-relative path: replacement
# identity}. Changing an entry is a reviewed source change.
REVIEWED = MappingProxyType(
    {
        ("skill", "agent/checkout-git-repository"): MappingProxyType(
            {
                "skills/agent/checkout-git-repository/SKILL.md": (
                    "sha256:2e2569c3abe6582a5e1a32a41a12923000a310e20da272f100ffc839ff152788"
                ),
                "skills/agent/checkout-git-repository/agents/openai.yaml": (
                    "sha256:3f1adcbcdb93b13ce307d1cab71c37ea28c9e975b40b0d5b16d22e8e74174d54"
                ),
                "skills/agent/checkout-git-repository/scripts/checkout.py": (
                    "sha256:b633a0164d74e8a373fed4a23c90534f6364d5d349511c5bd68cb9874afd5daf"
                ),
            }
        ),
    }
)

# The reviewed replacement provenance: the framework distribution and every
# framework project identity a released distribution packaged as the source of
# its replacement bytes. Append-only: a later release keeps recognising the
# replacements earlier releases applied.
REVIEWED_PROJECT_ID = "literate-ai"
REVIEWED_SOURCE_IDENTITIES = frozenset(
    {"sha256:9c4eac10c74ac360d969f6b3a3cf45ebade4325d6a838a7a8a55e62fa802f5bf"}
)

RESOURCE = "catalog_replacements"
PROVENANCE = "provenance.json"
PROVENANCE_SCHEMA = "literate-ai/catalog-replacement-provenance@1"


def _fail(name, message):
    raise ProjectLayoutPlanError(name, message)


def _identity(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


@dataclass(frozen=True, slots=True)
class ReplacementFile:
    path: str
    before: str
    after: bytes
    executable: bool

    @property
    def after_identity(self) -> str:
        return _identity(self.after)


@dataclass(frozen=True, slots=True)
class CatalogReplacement:
    kind: str
    name: str
    origin: CatalogImportSource
    source: CatalogImportSource
    files: tuple[ReplacementFile, ...]


class _Refused(Exception):
    pass


class InstalledFrameworkTree:
    """The reviewed replacement bytes and their provenance record as the
    CURRENT installed framework distribution packages them (a wheel needs no
    Git), captured once through the bounded planning capture owner."""

    def __init__(self, origin: ProjectInitializationOrigin, files):
        self.origin, self.files = origin, MappingProxyType(dict(files))

    def file(self, path: str):
        content = self.files.get(path)
        return None if content is None else (content, False)


# An owner outcome: its complete state is the origin and the captured bytes.
observable_state(InstalledFrameworkTree)


def _resource_paths() -> tuple[str, ...]:
    return (PROVENANCE, *sorted({path for pins in REVIEWED.values() for path in pins}))


@observed("catalog_replacement.installed_origin")
def installed_origin() -> ProjectInitializationOrigin:
    """The CURRENT installed framework origin: the framework resource owner's
    verified origin boundary (wheel-embedded for a wheel)."""
    from literate_ai.adapters import project_layout_framework_resources as resources

    return resources._read_current_origin()


@observed("catalog_replacement.installed_framework_tree")
def installed_framework_tree(origin=None, resource_root=None) -> InstalledFrameworkTree:
    """ONE read owner (OBSERVE/DERIVE ledger) for the whole installed-resource
    observation: the origin discovery, the package resource lookup (the
    ABSENT case included), the native root before and after, and the
    bounded captured bytes; its typed refusals and their precedence are
    unchanged and are recorded outcomes.

    The CURRENT installed framework origin (default: the framework resource
    owner's verified origin boundary, the wheel-embedded origin for a wheel)
    and the distribution's packaged replacement resources (default: the
    installed package's own ``catalog_replacements`` tree, beside its
    ``project_template``). Bounded capture, stable native root; typed refusal
    when anything is missing or unsafe."""
    from literate_ai.adapters import project_layout_framework_resources as resources
    from literate_ai.adapters.project_layout_planning import _capture

    if origin is None:
        origin = installed_origin()
    if type(origin) is not ProjectInitializationOrigin:
        _fail("catalog_replacement_unavailable", "exact installed origin required")
    if resource_root is None:
        resource_root = Path(resources._INITIALIZER_FILE).parent.parent / RESOURCE
    if not resource_root.is_dir():
        _fail(
            "catalog_replacement_unavailable",
            "the installed framework packages no reviewed replacement resources",
        )
    native = resources._native_root(resource_root)
    paths = _resource_paths()
    _nodes, captured = _capture(resource_root, selected_scopes=paths)
    resources._native_root(resource_root, native)
    return InstalledFrameworkTree(
        origin, {path: captured[path] for path in paths if path in captured}
    )


def _same_repository(first: str, second: str) -> bool:
    from literate_ai.repository_urls import canonical_repository_origin

    return canonical_repository_origin(first) == canonical_repository_origin(second)


FRAMEWORK_PREFIX = "litai/"


def _unprefixed(path: str) -> str:
    """A recorded import path as its framework-relative reviewed coordinate:
    a contained project records root-relative ``litai/...`` paths (the
    catalog owner relocates the record), a legacy one framework-relative."""
    return path.removeprefix(FRAMEWORK_PREFIX)


def _reviewed_files(item, pins) -> bool:
    paths = [row.path for row in item.files]
    prefixes = {path.startswith(FRAMEWORK_PREFIX) for path in paths}
    return (
        len(paths) == len(pins)
        and len(prefixes) == 1
        and {_unprefixed(path) for path in paths} == set(pins)
    )


def _split_ref(ref: str):
    if not ref.startswith("git:"):
        return None, None
    url, separator, revision = ref[4:].rpartition("@")
    return (url, revision) if separator and url and revision else (None, None)


def _provenance(tree, key, pins, project_id):
    """The packaged provenance record: exactly the reviewed pins for this
    item, the installed distribution, a well-formed framework identity."""
    from literate_ai.contracts import ContentIdentity

    raw = tree.file(PROVENANCE)
    try:
        record = json.loads(raw[0]) if raw is not None else None
        ContentIdentity.parse_uri(record["project_identity"])
    except (TypeError, KeyError, ValueError) as error:
        raise _Refused("replacement provenance record is unavailable") from error
    if (
        type(record) is not dict
        or set(record) != {"schema", "project_id", "project_identity", "items"}
        or record["schema"] != PROVENANCE_SCHEMA
        or record["project_id"] != project_id
        or project_id != REVIEWED_PROJECT_ID
        or record["project_identity"] not in REVIEWED_SOURCE_IDENTITIES
        or type(record["items"]) is not dict
        or record["items"].get(f"{key[0]}:{key[1]}") != dict(pins)
    ):
        raise _Refused("replacement provenance differs from the reviewed record")
    return record["project_identity"]


def _admit(item, read, origin, lineage, tree) -> CatalogReplacement:
    key = (item.kind, item.name)
    pins = REVIEWED.get(key)
    if pins is None:
        raise _Refused("item is outside the reviewed replacement set")
    if not _reviewed_files(item, pins):
        raise _Refused("imported file set differs from the reviewed set")
    source = item.source
    nodes = [
        node
        for node in _historical_nodes(source, lineage)
        if node.resolved_revision == origin.git_revision
    ]
    if (
        origin.distribution_name != source.project_id
        or source.transitive_ancestors
        or len(nodes) != 1
    ):
        raise _Refused(
            "recorded provenance is not the project's own installed framework "
            "at its initialization-origin revision"
        )
    files = []
    for row in sorted(item.files, key=lambda value: value.path):
        current = read(row.path)
        if current is None or _identity(current) != row.identity:
            raise _Refused("project bytes differ from the recorded import")
        reviewed = _unprefixed(row.path)
        replacement = tree.file(reviewed)
        if replacement is None or _identity(replacement[0]) != pins[reviewed]:
            raise _Refused("replacement bytes differ from the reviewed bytes")
        files.append(ReplacementFile(row.path, row.identity, *replacement))
    current = tree.origin
    if current.distribution_name != source.project_id:
        raise _Refused("the installed framework distribution differs")
    identity = _provenance(tree, key, pins, current.distribution_name)
    from literate_ai.repository_urls import canonical_repository_origin

    return CatalogReplacement(
        item.kind,
        item.name,
        source,
        CatalogImportSource(
            project_id=current.distribution_name,
            project_identity=identity,
            ref=(
                f"git:{canonical_repository_origin(current.repository_url)}"
                f"@{current.git_revision}"
            ),
            transitive_ancestors=(),
        ),
        tuple(files),
    )


def reviewed_catalog_replacements(read, imports, lineage, origin, *, candidates):
    """Admit the reviewed replacement of each candidate ``(kind, name)``.

    ``read(path)`` returns the project's current bytes for a framework-relative
    path. Returns ``(replacements, refusals)``: refusals are
    ``(kind, name, reason)``; a refused item keeps its blocker."""
    if (
        type(imports) is not CatalogImportsFile
        or type(lineage) is not RepositoryLineage
        or type(origin) is not ProjectInitializationOrigin
    ):
        _fail("catalog_continuation_profile", "exact provenance records required")
    by_key = {(item.kind, item.name): item for item in imports.imports}
    replacements, refusals, tree = [], [], None
    for key in candidates:
        item = by_key.get(key)
        if item is None:
            continue
        try:
            if key not in REVIEWED:
                raise _Refused("item is outside the reviewed replacement set")
            if tree is None:
                try:
                    tree = installed_framework_tree()
                except ProjectLayoutPlanError as exc:
                    raise _Refused(str(exc)) from exc
            value = _admit(item, read, origin, lineage, tree)
        except _Refused as refused:
            refusals.append((*key, str(refused)))
            continue
        if any(row.after_identity != row.before for row in value.files):
            replacements.append(value)
    return tuple(replacements), tuple(refusals)


def read_origin(read) -> ProjectInitializationOrigin:
    content = read(ORIGIN_PATH)
    if content is None:
        _fail("provenance_invalid", "initialization origin record is missing")
    return ProjectInitializationOrigin.from_dict(json.loads(content))


def public_rows(replacements, prefix: str) -> list[dict]:
    """The bindable rows (no bytes): one per replaced file (``prefix`` +
    the legacy framework-relative recorded path)."""
    return [
        {
            "kind": KIND,
            "item": f"{value.kind}:{value.name}",
            "path": prefix + row.path,
            "before": row.before,
            "after": row.after_identity,
            "executable": row.executable,
            "origin": value.origin.ref,
            "origin_identity": value.origin.project_identity,
            "source": value.source.ref,
            "source_identity": value.source.project_identity,
        }
        for value in replacements
        for row in value.files
        if row.after_identity != row.before
    ]


def replaced_imports(imports: CatalogImportsFile, replacements) -> CatalogImportsFile:
    """``imports`` with each replaced item's source and file identities
    advanced to the replacement (its ``copied_at`` kept: the established
    record, not a new observation)."""
    from dataclasses import replace

    from literate_ai.contracts import CatalogImportFile

    by_key = {(value.kind, value.name): value for value in replacements}
    seen = set()
    rows = []
    for item in imports.imports:
        value = by_key.get((item.kind, item.name))
        if value is None:
            rows.append(item)
            continue
        if item.source != value.origin or (item.kind, item.name) in seen:
            _fail(
                "closure_changed",
                "catalog replacement origin differs from the recorded import",
            )
        seen.add((item.kind, item.name))
        rows.append(
            replace(
                item,
                source=value.source,
                files=tuple(
                    CatalogImportFile(row.path, row.after_identity)
                    for row in value.files
                ),
            )
        )
    if seen != set(by_key):
        _fail("closure_changed", "catalog replacement item is not imported")
    return replace(imports, imports=tuple(rows))


_ROW_FIELDS = {
    "kind",
    "item",
    "path",
    "before",
    "after",
    "executable",
    "origin",
    "origin_identity",
    "source",
    "source_identity",
}


def decode_public_rows(rows) -> list[dict]:
    """Strict codec for the bound replacement rows (never authority)."""
    from literate_ai.contracts import ContentIdentity, ContractValidationError
    from literate_ai.contracts.paths import canonical_relative_posix_path

    def invalid(message):
        _fail("continuation_plan_invalid", f"catalog replacement row: {message}")

    if type(rows) is not list or not rows or len(rows) > 8192:
        invalid("bounded nonempty list required")
    seen = set()
    for row in rows:
        if type(row) is not dict or set(row) != _ROW_FIELDS:
            invalid("unknown or missing field")
        if row["kind"] != KIND or type(row["executable"]) is not bool:
            invalid("kind/executable")
        for key in ("item", "origin", "source", "path"):
            if type(row[key]) is not str or not row[key]:
                invalid(key)
        try:
            canonical_relative_posix_path(row["path"], label="replacement path")
            for key in ("before", "after", "origin_identity", "source_identity"):
                ContentIdentity.parse_uri(row[key])
        except (ValueError, ContractValidationError) as error:
            invalid(str(error))
        kind, _sep, name = row["item"].partition(":")
        relative = row["path"].removeprefix("litai/")
        pins = REVIEWED.get((kind, name))
        if (
            not row["path"].startswith("litai/")
            or pins is None
            or pins.get(relative) != row["after"]
            or row["path"] in seen
        ):
            invalid("outside the reviewed replacement set")
        if row["before"] == row["after"]:
            invalid("a replacement row must change bytes")
        seen.add(row["path"])
    return rows


def _historical_nodes(source, lineage):
    """Lineage nodes the record names EXACTLY: same project, identity,
    canonical repository and resolved revision (never URL alone)."""
    url, revision = _split_ref(source.ref)
    return [
        node
        for node in lineage.nodes
        if url is not None
        and node.project_id == source.project_id
        and node.resolved_revision == revision
        and node.project_identity.uri == source.project_identity
        and _same_repository(node.repository_url, url)
    ]


def is_applied_replacement(item, lineage, origin_url=None) -> bool:
    """An import record that IS an applied reviewed replacement: a reviewed
    (kind, name) whose recorded files are exactly the reviewed pins, whose
    source is the REVIEWED replacement provenance (the reviewed framework
    distribution, a reviewed source project identity, a Git revision of the
    framework's own origin authority: ``origin_url`` continued through the
    repository-origin authority; never required to be the running revision),
    and which names NO exact historical lineage node (URL-only lineage
    matching is not consulted). ``origin_url`` None = the installed origin."""
    import re

    from literate_ai.repository_urls import repository_origin_continues

    pins = REVIEWED.get((item.kind, item.name))
    source = item.source
    url, revision = _split_ref(source.ref)
    if not (
        pins is not None
        and _reviewed_files(item, pins)
        and {_unprefixed(row.path): row.identity for row in item.files} == dict(pins)
        and source.project_id == REVIEWED_PROJECT_ID
        and source.project_identity in REVIEWED_SOURCE_IDENTITIES
        and url is not None
        and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision) is not None
        and not source.transitive_ancestors
        and not _historical_nodes(source, lineage)
    ):
        return False
    if origin_url is None:
        origin_url = installed_origin().repository_url
    return repository_origin_continues(url, origin_url)


def replacement_owned_paths(imports, lineage, origin_url=None) -> frozenset[str]:
    """Paths of every applied reviewed replacement record (local authority
    for the ordinary classifier: never rolled back to the parent's bytes)."""
    owned = set()
    for item in imports.imports:
        if is_applied_replacement(item, lineage, origin_url):
            owned.update(row.path for row in item.files)
    return frozenset(owned)

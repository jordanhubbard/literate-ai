"""The one owner of the documentation-graph rules (ADR 0081, slice 1).

This module is the extension-free core of ``literate_ai.documentation``. The
canonical in-package gate and the standalone documentation unit run these same
bytes. It imports no extension module on the supported runtime: no ``hashlib``,
``urllib.parse``, ``pathlib`` or ``math``. Everything that touches a path, a URL
parser or the filesystem is an explicit port supplied by the caller:

- ``split`` turns one HTML-unescaped link destination into
  ``(scheme, has_netloc, path, fragment)``. The canonical port is
  ``urllib.parse.urlsplit`` plus ``unquote``; the restricted port in this module
  reproduces it exactly for a reviewed subset and raises
  ``DocumentationUnitUnsupported`` for anything else.
- ``resolve`` answers one link target from its source document and destination
  path with a ``LinkTarget``. The canonical port is the unchanged ``Path`` logic
  in ``literate_ai.documentation``; the unit receives the same answers from its
  parent through a read port.

Error codes, messages and their order are those of the gate before extraction.
"""

from __future__ import annotations

import html
import posixpath
import re
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from literate_ai.application.roadmap_dependencies import (
    RoadmapDependencyError,
    validate_roadmap_dependencies,
)
from literate_ai.application.roadmap_paths import RoadmapPaths

_FENCE = re.compile(r"^( {0,3})(`{3,}|~{3,})([^\r\n]*)$")
_REFERENCE_DEFINITION = re.compile(
    r"^ {0,3}\[([^\]]+)\]:[ \t]*(?:<([^>\r\n]*)>|([^\s]+))"
    r"(?:[ \t]+(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|\([^\)\r\n]*\)))?[ \t]*$"
)
_INLINE_LINK = re.compile(
    r"(!?)\[([^\]]*)\]\([ \t]*(?:<([^>\r\n]*)>|([^\s\)]+))"
    r"(?:[ \t]+(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|\([^\)\r\n]*\)))?[ \t]*\)"
)
_REFERENCE_LINK = re.compile(r"(!?)\[([^\]]+)\]\[([^\]]*)\]")
_SHORTCUT_REFERENCE = re.compile(r"(!?)\[([^\]]+)\]")
_RAW_HTML_NAVIGATION = re.compile(
    r"<[A-Za-z][^>]*\b(?:href|src|srcset)[ \t]*=", re.IGNORECASE
)
_ATX_HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t]+|$)(.*?)[ \t]*#*[ \t]*$")
_SETEXT_HEADING = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
_EXPLICIT_ANCHOR = re.compile(
    r"<[A-Za-z][^>]*\b(?:id|name)[ \t]*=[ \t]*"
    r"(?:\"([^\"]+)\"|'([^']+)')[^>]*>",
    re.IGNORECASE,
)
_HTML_TAG = re.compile(r"<[^>]+>")
_MARKDOWN_LINK_TEXT = re.compile(r"!?\[([^\]]+)\](?:\([^\)]*\)|\[[^\]]*\])")
_PUNCTUATION = re.compile(r"[^\w\-\s]", re.UNICODE)
_WHITESPACE = re.compile(r"\s+")
_REFERENCE_SPACE = re.compile(r"\s+")
_ALLOWED_REMOTE_SCHEMES = frozenset({"http", "https", "mailto"})
_ROADMAP_STATES = frozenset(
    {"active", "partial", "deferred", "completed", "historical"}
)
_ROADMAP_FIELD = re.compile(
    r"^ {0,3}-[ \t]+\*\*(Status|Owning queue item|Completion / archival evidence):\*\*"
    r"[ \t]+(.+?)[ \t]*$"
)
# urllib.parse.scheme_chars, spelled out so the core needs no URL module.
_SCHEME_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."
)
_ASCII_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

Split = Callable[[str], "tuple[str, bool, str, str | None]"]


class DocumentationError(ValueError):
    """A documentation spine is unsafe, broken, or unreachable."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class DocumentationUnitUnsupported(Exception):
    """The restricted form cannot reproduce the canonical outcome for an input."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class MarkdownLink:
    destination: str
    line: int
    image: bool = False
    syntax: str = "inline"


@dataclass(frozen=True, slots=True)
class LinkTarget:
    """The resolver port's answer for one local link destination.

    ``kind`` is ``symlink``, ``missing``, ``escape`` or ``ok``. Only ``ok``
    carries the project-relative POSIX ``target``, whether it is a regular
    file, whether its suffix is ``.md`` (case-folded), and whether it is a
    Python bytecode cache path.
    """

    kind: str
    target: str | None = None
    is_file: bool = False
    is_markdown: bool = False
    bytecode_cache: bool = False


@dataclass(frozen=True, slots=True)
class _ResolvedLink:
    source: str
    line: int
    target: str | None
    fragment: str | None
    image: bool
    external: bool

    def to_dict(self) -> dict[str, object]:
        value: dict[str, object] = {
            "source": self.source,
            "line": self.line,
            "image": self.image,
            "external": self.external,
        }
        if self.target is not None:
            value["target"] = self.target
        if self.fragment is not None:
            value["fragment"] = self.fragment
        return value


def restricted_split(raw: str) -> tuple[str, bool, str, str | None]:
    """``urlsplit`` + ``unquote`` for printable ASCII without ``%``, ``[`` or ``]``.

    For that subset ``urlsplit`` strips and removes nothing, validates no
    netloc and ``unquote`` is the identity, so the steps below are exactly its
    scheme, netloc, fragment and query splits. Any other destination is
    refused as unsupported instead of approximated.
    """

    if type(raw) is not str or any(
        not ("!" <= character <= "~") or character in "%[]" for character in raw
    ):
        raise DocumentationUnitUnsupported("link_destination_unsupported")
    scheme = ""
    rest = raw
    index = rest.find(":")
    if index > 0 and rest[0] in _ASCII_LETTERS:
        if all(character in _SCHEME_CHARACTERS for character in rest[:index]):
            scheme, rest = rest[:index].lower(), rest[index + 1 :]
    netloc = False
    if rest[:2] == "//":
        start = 2
        stop = len(rest)
        for delimiter in "/?#":
            found = rest.find(delimiter, start)
            if found >= 0:
                stop = min(stop, found)
        netloc = stop > start
        rest = rest[stop:]
    fragment = None
    if "#" in rest:
        rest, fragment = rest.split("#", 1)
    if "?" in rest:
        rest = rest.split("?", 1)[0]
    return scheme, netloc, rest, fragment or None


def _normalize_reference(value: str) -> str:
    return _REFERENCE_SPACE.sub(" ", value.strip()).casefold()


def _blank_inline_code(line: str) -> str:
    """Blank CommonMark-style code spans while preserving string offsets."""

    characters = list(line)
    index = 0
    while index < len(line):
        if line[index] != "`":
            index += 1
            continue
        end = index
        while end < len(line) and line[end] == "`":
            end += 1
        marker = line[index:end]
        closing = line.find(marker, end)
        stop = len(line) if closing < 0 else closing + len(marker)
        characters[index:stop] = " " * (stop - index)
        index = stop
    return "".join(characters)


def _visible_markdown_lines(content: str) -> tuple[str, ...]:
    """Return lines with fenced code, comments, and inline code blanked."""

    visible: list[str] = []
    fence_character: str | None = None
    fence_length = 0
    in_comment = False
    for original in content.splitlines():
        match = _FENCE.match(original)
        if fence_character is not None:
            stripped = original.lstrip(" ")
            if (
                len(original) - len(stripped) <= 3
                and stripped.startswith(fence_character * fence_length)
                and not stripped.startswith(fence_character * fence_length + "x")
                and set(stripped.rstrip()) <= {fence_character}
            ):
                fence_character = None
                fence_length = 0
            visible.append(" " * len(original))
            continue
        if match is not None:
            marker = match.group(2)
            fence_character = marker[0]
            fence_length = len(marker)
            visible.append(" " * len(original))
            continue

        characters = list(original)
        index = 0
        while index < len(original):
            if in_comment:
                closing = original.find("-->", index)
                if closing < 0:
                    characters[index:] = " " * (len(original) - index)
                    index = len(original)
                    continue
                characters[index : closing + 3] = " " * (closing + 3 - index)
                index = closing + 3
                in_comment = False
                continue
            opening = original.find("<!--", index)
            if opening < 0:
                break
            closing = original.find("-->", opening + 4)
            if closing < 0:
                characters[opening:] = " " * (len(original) - opening)
                in_comment = True
                break
            characters[opening : closing + 3] = " " * (closing + 3 - opening)
            index = closing + 3
        visible.append(_blank_inline_code("".join(characters)))
    return tuple(visible)


def extract_markdown_links(content: str) -> tuple[MarkdownLink, ...]:
    """Extract the supported Markdown navigation subset with source line numbers."""

    lines = _visible_markdown_lines(content)
    definitions: dict[str, tuple[str, int]] = {}
    definition_lines: set[int] = set()
    for number, line in enumerate(lines, 1):
        match = _REFERENCE_DEFINITION.match(line)
        if match is None:
            continue
        label = _normalize_reference(match.group(1))
        destination = match.group(2) if match.group(2) is not None else match.group(3)
        assert destination is not None
        previous = definitions.get(label)
        if previous is not None and previous[0] != destination:
            raise DocumentationError(
                "project.documentation_reference_ambiguous",
                f"Markdown reference {match.group(1)!r} has multiple targets",
            )
        definitions[label] = (destination, number)
        definition_lines.add(number)

    links: list[MarkdownLink] = []
    for number, line in enumerate(lines, 1):
        if number in definition_lines:
            continue
        if _RAW_HTML_NAVIGATION.search(line):
            raise DocumentationError(
                "project.documentation_html_navigation_unsupported",
                "raw HTML href/src/srcset navigation is not admitted; use Markdown",
            )
        consumed: list[tuple[int, int]] = []
        for match in _INLINE_LINK.finditer(line):
            destination = (
                match.group(3) if match.group(3) is not None else match.group(4)
            )
            assert destination is not None
            links.append(
                MarkdownLink(destination, number, match.group(1) == "!", "inline")
            )
            consumed.append(match.span())
        for match in _REFERENCE_LINK.finditer(line):
            if any(start <= match.start() < end for start, end in consumed):
                continue
            label = match.group(3) or match.group(2)
            definition = definitions.get(_normalize_reference(label))
            if definition is None:
                raise DocumentationError(
                    "project.documentation_reference_missing",
                    f"Markdown reference {label!r} has no definition",
                )
            links.append(
                MarkdownLink(definition[0], number, match.group(1) == "!", "reference")
            )
            consumed.append(match.span())
        for match in _SHORTCUT_REFERENCE.finditer(line):
            if any(start <= match.start() < end for start, end in consumed):
                continue
            definition = definitions.get(_normalize_reference(match.group(2)))
            if definition is None:
                continue
            links.append(
                MarkdownLink(definition[0], number, match.group(1) == "!", "shortcut")
            )
    return tuple(links)


def _heading_text(value: str) -> str:
    value = _MARKDOWN_LINK_TEXT.sub(lambda match: match.group(1), value)
    value = _HTML_TAG.sub("", value)
    return html.unescape(value).replace("`", "").replace("*", "")


def _slug(value: str) -> str:
    cleaned = _PUNCTUATION.sub("", _heading_text(value).casefold()).strip()
    return _WHITESPACE.sub("-", cleaned)


def markdown_anchors(content: str) -> frozenset[str]:
    """Return deterministic GitHub-style heading and explicit anchor identifiers."""

    lines = _visible_markdown_lines(content)
    anchors: set[str] = set()
    counts: dict[str, int] = {}

    def add_heading(value: str) -> None:
        base = _slug(value)
        if not base:
            return
        count = counts.get(base, 0)
        counts[base] = count + 1
        anchors.add(base if count == 0 else f"{base}-{count}")

    for index, line in enumerate(lines):
        for match in _EXPLICIT_ANCHOR.finditer(line):
            anchors.add(html.unescape(match.group(1) or match.group(2)))
        atx = _ATX_HEADING.match(line)
        if atx is not None:
            add_heading(atx.group(1))
            continue
        if index > 0 and _SETEXT_HEADING.match(line) and lines[index - 1].strip():
            add_heading(lines[index - 1].strip())
    return frozenset(anchors)


def _roadmap_area(path: str, namespace: RoadmapPaths | None = None) -> str | None:
    namespace = namespace or RoadmapPaths()
    if path == namespace.queue or not path.endswith(".md"):
        return None
    if path.startswith(namespace.active_root + "/"):
        return "active"
    if path.startswith(namespace.history_root + "/"):
        return "history"
    return None


def _roadmap_header_fields(path: str, content: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in _visible_markdown_lines(content):
        if re.match(r"^ {0,3}##(?:[ \t]+|$)", line):
            break
        match = _ROADMAP_FIELD.match(line)
        if match is None:
            continue
        name, value = match.groups()
        if name in fields:
            raise DocumentationError(
                "project.roadmap_lifecycle_header_duplicate",
                f"detailed roadmap repeats lifecycle field {name!r}: {path}",
            )
        fields[name] = value.strip()
    missing = tuple(
        name
        for name in ("Status", "Owning queue item", "Completion / archival evidence")
        if name not in fields
    )
    if missing:
        raise DocumentationError(
            "project.roadmap_lifecycle_header_missing",
            "detailed roadmap lifecycle header is missing "
            + ", ".join(missing)
            + f": {path}",
        )
    return fields


def _roadmap_owner_fragment(
    *,
    path: str,
    value: str,
    active_work_anchors: frozenset[str],
    active_work_path: str,
    split: Split,
) -> str:
    links = tuple(link for link in extract_markdown_links(value) if not link.image)
    if len(links) != 1:
        raise DocumentationError(
            "project.roadmap_lifecycle_owner_invalid",
            "detailed roadmap Owning queue item must contain exactly one Markdown "
            f"link to active-work.md: {path}",
        )
    scheme, netloc, destination, fragment = split(
        html.unescape(links[0].destination.strip())
    )
    target = posixpath.normpath(posixpath.join(posixpath.dirname(path), destination))
    fragment = fragment or ""
    if (
        scheme
        or netloc
        or "\\" in destination
        or target != active_work_path
        or not fragment
    ):
        raise DocumentationError(
            "project.roadmap_lifecycle_owner_invalid",
            "detailed roadmap Owning queue item must target one heading in "
            f"{active_work_path}: {path}",
        )
    if fragment not in active_work_anchors:
        raise DocumentationError(
            "project.roadmap_lifecycle_owner_dangling",
            f"detailed roadmap Owning queue item is unavailable: {path}#{fragment}",
        )
    return fragment


def _validate_roadmap_namespace(
    documents: Mapping[str, str], namespace: RoadmapPaths, split: Split
) -> None:
    """Require explicit ownership and terminal evidence for detailed roadmaps."""

    roadmap_paths = tuple(
        path for path in sorted(documents) if _roadmap_area(path, namespace) is not None
    )
    if not roadmap_paths:
        return
    active_work = documents.get(namespace.queue)
    if active_work is None:
        raise DocumentationError(
            "project.roadmap_lifecycle_queue_missing",
            f"detailed roadmaps require {namespace.queue}",
        )
    active_work_anchors = markdown_anchors(active_work)
    for path in roadmap_paths:
        area = _roadmap_area(path, namespace)
        assert area is not None
        fields = _roadmap_header_fields(path, documents[path])
        status = fields["Status"]
        if status not in _ROADMAP_STATES:
            raise DocumentationError(
                "project.roadmap_lifecycle_status_invalid",
                f"detailed roadmap has unknown Status {status!r}: {path}",
            )
        if (area == "active" and status == "historical") or (
            area == "history" and status != "historical"
        ):
            raise DocumentationError(
                "project.roadmap_lifecycle_location_invalid",
                "detailed roadmap Status "
                f"{status!r} conflicts with its location: {path}",
            )
        _roadmap_owner_fragment(
            path=path,
            value=fields["Owning queue item"],
            active_work_anchors=active_work_anchors,
            active_work_path=namespace.queue,
            split=split,
        )
        evidence = fields["Completion / archival evidence"]
        if status in {"completed", "historical"}:
            evidence_links = tuple(
                link for link in extract_markdown_links(evidence) if not link.image
            )
            if not evidence_links:
                raise DocumentationError(
                    "project.roadmap_lifecycle_evidence_missing",
                    "completed or historical roadmap requires linked completion or "
                    f"archival evidence: {path}",
                )


def validate_roadmap_lifecycle_with(
    documents: Mapping[str, str], *, framework_directory: str | None, split: Split
) -> None:
    """Validate selected framework plans and separately declared host plans."""

    selected = RoadmapPaths.for_framework(framework_directory)
    _validate_roadmap_namespace(documents, selected, split)
    if framework_directory is not None:
        _validate_roadmap_namespace(documents, RoadmapPaths(), split)


def decode_documents(documents: Mapping[str, bytes]) -> dict[str, str]:
    """Require Markdown documents and decode each as UTF-8, in canonical order."""

    if not documents:
        raise DocumentationError(
            "project.documentation_missing",
            "declared documentation roots contain no Markdown documents",
        )
    contents: dict[str, str] = {}
    for path, value in documents.items():
        try:
            contents[path] = value.decode("utf-8")
        except UnicodeError as exc:
            raise DocumentationError(
                "project.documentation_invalid",
                f"declared Markdown document is not UTF-8: {path}",
            ) from exc
    return contents


def validate_documentation_queues(
    contents: Mapping[str, str], *, framework_directory: str | None, split: Split
) -> None:
    """Dependency and lifecycle rules for the selected (and host) roadmap queues."""

    try:
        selected = RoadmapPaths.for_framework(framework_directory)
        queues = {selected.queue}
        if framework_directory is not None:
            queues.add(RoadmapPaths().queue)
        for queue in sorted(queues):
            if queue in contents:
                validate_roadmap_dependencies(contents[queue])
    except RoadmapDependencyError as exc:
        raise DocumentationError(exc.code, exc.message) from exc
    validate_roadmap_lifecycle_with(
        contents, framework_directory=framework_directory, split=split
    )


def validate_graph(
    *,
    contents: Mapping[str, str],
    asset_paths: frozenset[str] | set[str],
    skill_relative: str,
    skill_content: str,
    split: Split,
    resolve: Callable[[str, str], LinkTarget],
) -> dict[str, object]:
    """Validate every local link and require a fully reachable documentation spine.

    ``contents`` are the decoded Markdown documents in caller order. Returns the
    entry point, the reachable documents and the resolved links; the caller
    attaches asset identities from bytes it already holds.
    """

    document_paths = set(contents)
    all_contents = {skill_relative: skill_content, **contents}
    anchors = {path: markdown_anchors(content) for path, content in contents.items()}
    edges: dict[str, set[str]] = {path: set() for path in all_contents}
    referenced_assets: set[str] = set()
    resolved_links: list[_ResolvedLink] = []

    for source, content in all_contents.items():
        for link in extract_markdown_links(content):
            raw = html.unescape(link.destination.strip())
            scheme, netloc, destination, fragment = split(raw)
            if scheme:
                if scheme.casefold() not in _ALLOWED_REMOTE_SCHEMES:
                    raise DocumentationError(
                        "project.documentation_link_scheme_invalid",
                        "unsupported documentation link scheme in "
                        f"{source}:{link.line}",
                    )
                if link.image:
                    raise DocumentationError(
                        "project.documentation_remote_asset",
                        "remote documentation assets are not content-identified: "
                        f"{source}:{link.line}",
                    )
                resolved_links.append(
                    _ResolvedLink(source, link.line, None, None, False, True)
                )
                continue
            if netloc or raw.startswith("//"):
                raise DocumentationError(
                    "project.documentation_link_scheme_invalid",
                    "protocol-relative documentation link is unsupported: "
                    f"{source}:{link.line}",
                )
            if "\\" in destination or destination.startswith("/"):
                raise DocumentationError(
                    "project.documentation_link_escape",
                    "documentation link is not a relative POSIX path: "
                    f"{source}:{link.line}",
                )
            answer = resolve(source, destination)
            if answer.kind == "symlink":
                raise DocumentationError(
                    "project.documentation_link_symlink",
                    "documentation link traverses a symbolic link: "
                    f"{source}:{link.line}",
                )
            if answer.kind == "missing":
                raise DocumentationError(
                    "project.documentation_link_missing",
                    f"documentation link target is unavailable: {source}:{link.line}",
                )
            if answer.kind == "escape":
                raise DocumentationError(
                    "project.documentation_link_escape",
                    f"documentation link escapes the project: {source}:{link.line}",
                )
            if answer.kind != "ok" or type(answer.target) is not str:
                raise DocumentationUnitUnsupported("resolver_answer_invalid")
            target_relative = answer.target
            if answer.bytecode_cache:
                raise DocumentationError(
                    "project.documentation_link_generated_cache",
                    "documentation links must target authored content, not Python "
                    f"bytecode caches: {source}:{link.line} -> {target_relative}",
                )
            if source == skill_relative and target_relative not in document_paths:
                raise DocumentationError(
                    "project.agent_skill_documentation_undeclared",
                    "agent onboarding links must not target undeclared documentation: "
                    + destination,
                )
            if answer.is_file and answer.is_markdown:
                if target_relative not in document_paths:
                    raise DocumentationError(
                        "project.documentation_markdown_undeclared",
                        "documentation links to undeclared Markdown: "
                        f"{source}:{link.line}",
                    )
                edges[source].add(target_relative)
                if fragment is not None and fragment not in anchors[target_relative]:
                    raise DocumentationError(
                        "project.documentation_fragment_missing",
                        "documentation fragment is unavailable: "
                        f"{source}:{link.line}#{fragment}",
                    )
            elif fragment is not None:
                raise DocumentationError(
                    "project.documentation_fragment_invalid",
                    "documentation fragment targets non-Markdown content: "
                    f"{source}:{link.line}",
                )
            if target_relative in asset_paths:
                referenced_assets.add(target_relative)
            resolved_links.append(
                _ResolvedLink(
                    source,
                    link.line,
                    target_relative,
                    fragment,
                    link.image,
                    False,
                )
            )

    roots = edges[skill_relative] - {skill_relative}
    if not roots:
        raise DocumentationError(
            "project.agent_skill_documentation_missing",
            "agent onboarding skill must link to declared documentation",
        )
    reachable: set[str] = {skill_relative} & document_paths
    pending = deque(sorted(roots))
    while pending:
        current = pending.popleft()
        if current in reachable:
            continue
        reachable.add(current)
        pending.extend(sorted(edges.get(current, set()) - reachable))
    unreachable = sorted(document_paths - reachable)
    if unreachable:
        raise DocumentationError(
            "project.documentation_unreachable",
            f"declared documentation is unreachable from {skill_relative}: "
            + ", ".join(unreachable[:5]),
        )
    unreferenced_assets = sorted(set(asset_paths) - referenced_assets)
    if unreferenced_assets:
        raise DocumentationError(
            "project.documentation_asset_unreferenced",
            "declared documentation assets are not referenced: "
            + ", ".join(unreferenced_assets[:5]),
        )
    return {
        "entrypoint": skill_relative,
        "reachable_documents": sorted(reachable),
        "links": [item.to_dict() for item in resolved_links],
    }


def link_requests(
    contents: Mapping[str, str], skill_relative: str, skill_content: str, split: Split
) -> list[list[str]]:
    """Every (source, destination) a full run may resolve, in canonical order.

    Used only by the unit to ask its parent for all resolver answers at once.
    It stops at the first extraction or split failure; the full run then
    reports that failure exactly where the canonical order would.
    """

    requests: list[list[str]] = []
    for source, content in {skill_relative: skill_content, **contents}.items():
        try:
            links = extract_markdown_links(content)
        except DocumentationError:
            return requests
        for link in links:
            try:
                scheme, netloc, destination, _fragment = split(
                    html.unescape(link.destination.strip())
                )
            except DocumentationUnitUnsupported:
                return requests
            if scheme or netloc or "\\" in destination or destination.startswith("/"):
                continue
            requests.append([source, destination])
    return requests


def validate_documentation_bytes(
    *,
    documents: Mapping[str, bytes],
    asset_paths: frozenset[str] | set[str],
    skill_relative: str,
    skill_bytes: bytes,
    framework_directory: str | None,
    split: Split,
    resolve: Callable[[str, str], LinkTarget],
) -> dict[str, object]:
    """The unit entry: the canonical gate's sequence over already-held bytes.

    Decode, queue rules, agent-skill decode, then the graph, in the order of
    ``literate_ai.documentation.validate_documentation_graph`` when that gate
    is given the skill bytes. The parent resolves the skill path beforehand.
    """

    contents = decode_documents(documents)
    validate_documentation_queues(
        contents, framework_directory=framework_directory, split=split
    )
    try:
        skill_content = skill_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise DocumentationError(
            "project.agent_skill_invalid", "agent onboarding skill is unreadable"
        ) from exc
    return validate_graph(
        contents=contents,
        asset_paths=asset_paths,
        skill_relative=skill_relative,
        skill_content=skill_content,
        split=split,
        resolve=resolve,
    )

"""Verified base custody and deterministic text merging for project updates.

The checkpoint records upstream bytes, never the merged local overlay. It is
committed with the update transaction, so a second update has the correct base.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path, PosixPath, PurePosixPath

from literate_ai.contracts import ContentIdentity, ProjectUpdateClassification
from literate_ai.projects import (
    ProjectConfigurationStore,
    contained_catalog_coordinates,
)

from .initialized_records import ProjectUpdateError as _ProjectUpdateError
from .project_layout_observation import observable_state, observed

CHECKPOINT = ".literate/update-bases.json"
SCHEMA = "literate-ai/update-bases@1"
MAX_BYTES = 64 * 1024 * 1024


class UpdateBaseEntryBudgetExceeded(_ProjectUpdateError):
    """A well-formed checkpoint's entry count exceeds the caller's entry bound.

    A budget refusal, not a malformed or mismatched checkpoint: it carries the
    observed ``entry_count`` and the caller-supplied ``maximum_entries`` so the
    owner that derived that bound can classify it. The public code and message
    are unchanged, so existing callers see the same ``ProjectUpdateError``.
    """

    def __init__(self, entry_count: int, maximum_entries: int) -> None:
        super().__init__(
            "project.update_base_invalid",
            "checkpoint entries exceed the explicit bound",
        )
        self.entry_count = entry_count
        self.maximum_entries = maximum_entries


def digest(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


class ObservedPathCustody:
    """One update-base DECODE's no-follow link/reparse walk.

    ``initialized_records._project_path`` proves that no component of a
    project coordinate is a link or reparse point by ``lstat``-ing every
    prefix. EVERY walk of every entry still probes EVERY prefix live, charging
    the active operation ledger (``charged_captures``) BEFORE each ``lstat``,
    in the original order and with the original errors: a link verdict is
    never reused, not even within one decode (Codex counter: a prefix that
    becomes a link and is restored between two walks of the same decode must
    refuse the second walk exactly as the original does).

    What a decode shares is PURE PATH ARITHMETIC only (``_walk_parts``):
    ``safe_path``'s own parse of the coordinate and each prefix's joined
    ``Path`` and ``fspath`` key, built once per decode from immutable
    standard-type inputs. No probe result, stamp or freshness is cached.

    ``still_equal`` (after the decode) re-probes every first-observed
    coordinate, charged again; a difference, or any probe that raises,
    discards the result and the caller re-runs the original per-walk decode
    against the live tree. Never persisted.

    ``memo=False`` is the original per-walk proof without the record: the
    fallback.
    """

    __slots__ = ("_links", "_memo", "_paths")

    def __init__(self, *, memo: bool = True) -> None:
        self._links: dict[str, tuple[Path, str, bool]] = {}
        self._memo = memo
        # PATH ARITHMETIC ONLY (never a probe result): (root, prefix) ->
        # (joined path, its fspath key), for this decode's own walks.
        self._paths: dict[tuple[str, str], tuple[Path, str]] = {}

    @property
    def observed(self) -> int:
        """How many distinct coordinates this decode has probed."""
        return len(self._links)

    def project_path(self, root: Path, relative: str) -> Path:
        from .project_updates import ProjectUpdateError

        path = root
        prefix = ""
        for part in Path(relative).parts:
            path /= part
            prefix = part if not prefix else prefix + "/" + part
            link = _charged_link_probe(root, prefix, path)
            if self._memo:
                self._links.setdefault(os.fspath(path), (root, prefix, link))
            if link:
                raise ProjectUpdateError(
                    "project.update_path_unsafe",
                    "initialized framework path crosses a link or reparse point: "
                    f"{relative}",
                )
        return path

    def _walk_parts(self, root: Path, relative: str, parts) -> Path:
        """``project_path`` for a coordinate ``safe_path`` already parsed.

        Identical probes, charges, order and errors: every prefix of every
        walk is charged and probed live with the same (root, prefix, path) as
        ``project_path``. Only the pure path arithmetic is shared: ``parts`` is
        ``safe_path``'s own ``PurePosixPath`` parse (equal to
        ``PosixPath(relative).parts``), and each prefix's joined ``Path`` and
        ``fspath`` key are built once per decode. Anything but the standard
        POSIX types (or the per-walk fallback) takes the original walk."""
        if (
            not self._memo
            or type(root) is not _POSIX_PATH
            or type(relative) is not str
            or type(parts) is not tuple
            or not parts
            or any(type(part) is not str for part in parts)
        ):
            return self.project_path(root, relative)
        from .project_updates import ProjectUpdateError

        base = os.fspath(root)
        path = root
        prefix = ""
        paths = self._paths
        for part in parts:
            prefix = part if not prefix else prefix + "/" + part
            joined = paths.get((base, prefix))
            if joined is None:
                path = path / part
                joined = (path, os.fspath(path))
                paths[(base, prefix)] = joined
            else:
                path = joined[0]
            link = _charged_link_probe(root, prefix, path)
            self._links.setdefault(joined[1], (root, prefix, link))
            if link:
                raise ProjectUpdateError(
                    "project.update_path_unsafe",
                    "initialized framework path crosses a link or reparse point: "
                    f"{relative}",
                )
        return path

    def still_equal(self) -> bool:
        """Re-probe every recorded coordinate now; False on any difference."""
        for key, (root, prefix, link) in self._links.items():
            try:
                if _charged_link_probe(root, prefix, Path(key)) != link:
                    return False
            except OSError:
                return False
        return True


def _charged_link_probe(root: Path, prefix: str, path: Path) -> bool:
    from literate_ai._filesystem import path_is_link_or_reparse

    charge = _operation_charge()
    if charge is not None:
        charge(root, prefix)
    return path_is_link_or_reparse(path)


def _operation_charge():
    """The active operation ledger's charge (``charged_captures``), if any."""
    from .project_layout_planning import _CAPTURE_CHARGE

    return _CAPTURE_CHARGE.get()


@observed("update_merge.safe_path")
def safe_path(
    root: Path, relative: str, custody: ObservedPathCustody | None = None
) -> Path:
    from .project_updates import ProjectUpdateError, _project_path

    parsed = PurePosixPath(relative)
    if (
        not relative
        or not parsed.parts
        or parsed.is_absolute()
        or parsed.as_posix() != relative
        or ".." in parsed.parts
        or "\\" in relative
        or ":" in relative
        or parsed.parts[0] == ".git"
    ):
        raise ProjectUpdateError("project.update_path_unsafe", "unsafe update path")
    if custody is not None:
        if (
            type(custody) is ObservedPathCustody
            and ObservedPathCustody.project_path is _ORIGINAL_PROJECT_PATH
        ):
            # Reuse this function's own parse (no second Path parse).
            return custody._walk_parts(root, relative, parsed.parts)
        return custody.project_path(root, relative)
    return _project_path(root, relative)


_POSIX_PATH = PosixPath if os.name == "posix" else None
_ORIGINAL_PROJECT_PATH = ObservedPathCustody.project_path


class UpdateBases:
    def __init__(self, root: Path, *, observe_once: bool = False):
        """Read the live checkpoint.

        ``observe_once`` (planning readers): this read and decode walk with
        ``ObservedPathCustody`` (every prefix still probed live at every walk;
        only pure path arithmetic is shared). Writers keep the plain walk.
        """
        from .project_updates import ProjectUpdateError

        self.root = root
        context = ProjectConfigurationStore.context(root)
        self.checkpoint = (
            context.framework_path(CHECKPOINT).relative_to(root).as_posix()
        )
        self.metadata_prefix = (
            context.framework_path(".literate").relative_to(root).as_posix() + "/"
        )
        path = safe_path(root, self.checkpoint)
        if path.is_file() and path.stat().st_size > MAX_BYTES:
            raise ProjectUpdateError(
                "project.update_base_oversized", "update baseline exceeds byte limit"
            )
        self._decode(
            path.read_bytes() if path.is_file() else None, observe_once=observe_once
        )

    @classmethod
    def from_observed(
        cls,
        root: Path,
        content: bytes | None,
        *,
        maximum_entries: int | None = None,
        context=None,
        observe_once: bool = False,
    ) -> UpdateBases:
        """Decode an already bounded observation without reopening its checkpoint.

        This is store data, not ownership or write authority. Publication still
        requires the original bytes to match the actual current checkpoint.
        ``context`` is an observation's OWN project context (a planned
        predecessor's); omitted, the live context is discovered.
        """
        result = cls.__new__(cls)
        result.root = root
        if context is None:
            context = ProjectConfigurationStore.context(root)
        elif context.root != root:
            raise ValueError("update bases context belongs to another root")
        result.checkpoint = (
            context.framework_path(CHECKPOINT).relative_to(root).as_posix()
        )
        result.metadata_prefix = (
            context.framework_path(".literate").relative_to(root).as_posix() + "/"
        )
        result._decode(
            content, maximum_entries=maximum_entries, observe_once=observe_once
        )
        return result

    def _decode(
        self,
        content: bytes | None,
        *,
        maximum_entries: int | None = None,
        observe_once: bool = False,
    ) -> None:
        """Decode; ``observe_once`` walks with ``ObservedPathCustody`` (live
        probes at every walk), re-proves the record after use and otherwise
        falls back to the original per-walk decode."""
        if not observe_once:
            self._decode_with(content, maximum_entries, None)
            return
        from .project_updates import ProjectUpdateError

        custody = ObservedPathCustody()
        try:
            self._decode_with(content, maximum_entries, custody)
        except (ProjectUpdateError, OSError):
            # Refusals are never derived from the record: the original walk
            # decides them against the live tree (charged probes).
            self._decode_with(content, maximum_entries, ObservedPathCustody(memo=False))
            return
        if not custody.still_equal():
            self._decode_with(content, maximum_entries, ObservedPathCustody(memo=False))

    def _decode_with(
        self,
        content: bytes | None,
        maximum_entries: int | None,
        custody: ObservedPathCustody | None,
    ) -> None:
        from .project_updates import ProjectUpdateError

        root = self.root
        self.original = content
        self.blobs: dict[str, bytes] = {}
        self.scopes: dict[str, dict[str, str]] = {"framework": {}, "catalog": {}}
        self.sources: dict[str, str] = {}
        self.created_directories: list[Path] = []
        self._intended_content: bytes | None = None
        self.entry_count = 0
        self.published_node = None
        if maximum_entries is not None and (
            type(maximum_entries) is not int or maximum_entries < 0
        ):
            raise ProjectUpdateError(
                "project.update_base_invalid", "invalid entry bound"
            )
        if self.original is None:
            return
        try:
            if not isinstance(self.original, bytes):
                raise ValueError("checkpoint observation must contain bytes")
            if len(self.original) > MAX_BYTES:
                raise ValueError("checkpoint exceeds byte limit")
            value = json.loads(self.original)
            if (
                not isinstance(value, dict)
                or set(value) != {"schema", "blobs", "framework", "catalog", "sources"}
                or value["schema"] != SCHEMA
            ):
                raise ValueError("unsupported checkpoint")
            inventories = (*self.scopes, "blobs", "sources")
            if any(not isinstance(value[key], dict) for key in inventories):
                raise ValueError("checkpoint inventories must be mappings")
            self.entry_count = sum(len(value[key]) for key in inventories)
            if maximum_entries is not None and self.entry_count > maximum_entries:
                raise UpdateBaseEntryBudgetExceeded(self.entry_count, maximum_entries)
            for key, encoded in value["blobs"].items():
                content = base64.b64decode(encoded, validate=True)
                if digest(content) != key:
                    raise ValueError("base content identity mismatch")
                self.blobs[key] = content
            for scope in self.scopes:
                for relative, key in value[scope].items():
                    safe_path(root, relative, custody)
                    if relative.startswith(self.metadata_prefix):
                        raise ValueError("update metadata cannot be a merge target")
                    ContentIdentity.parse_uri(key)
                    self.scopes[scope][relative] = key
            for relative, ref in value["sources"].items():
                safe_path(root, relative, custody)
                if not isinstance(ref, str) or not ref.startswith("git:"):
                    raise ValueError("invalid historical source")
                self.sources[relative] = ref
        except UpdateBaseEntryBudgetExceeded:
            raise
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise ProjectUpdateError("project.update_base_invalid", str(exc)) from exc

    def identities(self, scope: str) -> dict[str, ContentIdentity]:
        return {
            path: ContentIdentity.parse_uri(key)
            for path, key in self.scopes[scope].items()
        }

    def get(self, identity: ContentIdentity | None) -> bytes | None:
        return None if identity is None else self.blobs.get(identity.uri)

    def retain(self, content: bytes) -> None:
        self.blobs[digest(content)] = content

    def remember_catalog(self, imports) -> None:
        """Retain unresolved provenance before the import manifest is advanced."""
        for imported in imports:
            for file in imported.files:
                self.scopes["catalog"].setdefault(file.path, file.identity)
                if imported.source.ref.startswith("git:"):
                    self.sources.setdefault(file.path, imported.source.ref)

    def advance(self, scope: str, path: str, content: bytes | None) -> None:
        safe_path(self.root, path)
        if content is None:
            self.scopes[scope].pop(path, None)
            if scope == "catalog":
                self.sources.pop(path, None)
        else:
            self.retain(content)
            self.scopes[scope][path] = digest(content)

    def serialized(self) -> bytes:
        from .project_updates import ProjectUpdateError

        content = (
            json.dumps(
                {
                    "schema": SCHEMA,
                    **self.scopes,
                    "sources": self.sources,
                    "blobs": {
                        key: base64.b64encode(blob).decode("ascii")
                        for key, blob in sorted(self.blobs.items())
                    },
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        ).encode()
        if len(content) > MAX_BYTES:
            raise ProjectUpdateError(
                "project.update_base_oversized", "update baseline exceeds byte limit"
            )
        return content

    def write(
        self, *, before_write: Callable[[Path], None] | None = None, _observation=None
    ) -> bytes | None:
        from .project_update_apply import _write_exact
        from .project_updates import ProjectUpdateError

        path = safe_path(self.root, self.checkpoint)
        observed = (
            (path.read_bytes() if path.is_file() else None)
            if _observation is None
            else _observation.read(self.checkpoint, optional=True)
        )
        if observed != self.original:
            raise ProjectUpdateError(
                "project.update_base_changed", "update baseline changed; re-plan"
            )
        if _observation is not None:
            _observation.check_publication(self)
        content = self.serialized()
        if content != self.original:
            parent = path.parent
            while parent != self.root and not parent.exists():
                self.created_directories.append(parent)
                parent = parent.parent
            if before_write is not None:
                before_write(path)
                self._intended_content = content
            self.published_node = (
                _write_exact(path, content)
                if _observation is None
                else _write_exact(path, content, _observation=_observation)
            )
            if _observation is not None:
                _observation.after_publication(path, content, self.published_node)
        elif _observation is not None:
            self.published_node = _observation.original_node(self.checkpoint)
        return None if _observation is None else content

    def checkpoint_needs_rollback(self) -> bool:
        """Check exact bytes even if the write raised after atomic replacement."""
        from .project_updates import ProjectUpdateError

        if self._intended_content is None:
            return False
        path = safe_path(self.root, self.checkpoint)
        if path.is_file() and path.stat().st_size > MAX_BYTES:
            raise ProjectUpdateError(
                "project.update_base_oversized", "update baseline exceeds byte limit"
            )
        observed = path.read_bytes() if path.is_file() else None
        if observed == self.original:
            return False
        if observed != self._intended_content:
            raise ProjectUpdateError(
                "project.update_base_changed", "update baseline changed before rollback"
            )
        return True

    def rollback(
        self,
        *,
        before_write: Callable[[Path], None] | None = None,
        require_intended: bool = False,
    ) -> None:
        from .project_update_apply import _write_exact

        path = safe_path(self.root, self.checkpoint)
        if require_intended and not self.checkpoint_needs_rollback():
            return
        if before_write is not None:
            before_write(path)
        if self.original is None:
            path.unlink(missing_ok=True)
        else:
            _write_exact(path, self.original)
        for directory in self.created_directories:
            try:
                directory.rmdir()
            except OSError:
                pass


def merge_text(
    base: bytes, ours: bytes, theirs: bytes, *, maximum_output_bytes=None
) -> bytes | None:
    """Return a clean Git diff3 result; never expose conflict markers as output."""
    from .project_updates import ProjectUpdateError

    for content in (base, ours, theirs):
        if len(content) > 16 * 1024 * 1024 or b"\0" in content:
            return None
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            return None
    with tempfile.TemporaryDirectory(prefix="litai-merge-") as directory:
        paths = [Path(directory) / name for name in ("ours", "base", "theirs")]
        for path, content in zip(paths, (ours, base, theirs), strict=True):
            path.write_bytes(content)
        try:
            command = [
                "git",
                "merge-file",
                "--stdout",
                "--diff3",
                *(str(p) for p in paths),
            ]
            if maximum_output_bytes is None:
                result = subprocess.run(
                    command, capture_output=True, timeout=30, check=False
                )
            else:
                import os

                from .builders import run_bounded_process

                environment = {
                    key: value
                    for key, value in os.environ.items()
                    if not key.startswith("GIT_")
                }
                environment.update(
                    GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull
                )
                result = run_bounded_process(
                    command,
                    cwd=Path(directory),
                    environment=environment,
                    timeout_seconds=30,
                    stdout_limit_bytes=maximum_output_bytes,
                    stderr_limit_bytes=4096,
                    error_prefix="project.update_merge",
                )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ProjectUpdateError(
                "project.update_merge_unavailable", "Git text merge could not run"
            ) from exc
    if result.returncode == 0:
        return result.stdout
    if 1 <= result.returncode <= 127:
        return None
    raise ProjectUpdateError("project.update_merge_failed", "Git text merge failed")


def enrich_merge(
    item,
    base: bytes | None,
    ours: bytes | None,
    theirs: bytes | None,
    *,
    _observation=None,
):
    if item.classification is not ProjectUpdateClassification.CONFLICT or base is None:
        return item
    if digest(base) != (item.baseline_identity.uri if item.baseline_identity else None):
        return item
    limit = (
        None if _observation is None else _observation.reserve_merge(base, ours, theirs)
    )
    try:
        base_text = base.decode("utf-8") if b"\0" not in base else None
    except UnicodeDecodeError:
        base_text = None
    if base_text is None:
        return item
    merged = (
        None
        if ours is None or theirs is None
        else (
            merge_text(base, ours, theirs)
            if _observation is None
            else merge_text(base, ours, theirs, maximum_output_bytes=limit)
        )
    )
    return replace(
        item,
        base_text=base_text,
        classification=(
            ProjectUpdateClassification.MERGEABLE
            if merged is not None
            else item.classification
        ),
        merged_text=None if merged is None else merged.decode("utf-8"),
    )


def recover_bases(root, files, bases, reader=None, origin=None):
    """Recover legacy identity-only bases, accepting only exact digest matches."""
    from urllib.parse import urlsplit

    from literate_ai.contracts import CatalogImportsFile, RepositoryParentReference
    from literate_ai.repository_urls import github_repository_coordinate

    from .project_initialization import _STARTER_TEMPLATE_FILES, _TEMPLATE_FILES
    from .repository_lineage import GitRepositoryLineageError

    missing = {
        item.path: item.baseline_identity
        for item in files
        if item.classification is ProjectUpdateClassification.CONFLICT
        and item.baseline_identity is not None
        and bases.get(item.baseline_identity) is None
    }
    if not missing or reader is None:
        return

    def historical(url, revision):
        # Recorded provenance may use GitHub's SCP spelling, which is not a URL.
        # Spell it as the same SSH transport; never change an existing URL's
        # transport, because a private repository may authenticate only over SSH.
        coordinate = None if urlsplit(url).scheme else github_repository_coordinate(url)
        if coordinate is not None:
            url = "ssh://git@github.com/{}/{}".format(*coordinate)
        try:
            return RepositoryParentReference(url, revision)
        except ValueError:
            # An unusable historical locator leaves an explicit unresolved conflict.
            return None

    groups = {}
    if origin is not None:
        reference = historical(origin.repository_url, origin.git_revision)
        resources = {**_TEMPLATE_FILES, **_STARTER_TEMPLATE_FILES}
        paths = set(missing)
        paths.update(
            "src/literate_ai/project_template/" + resources.get(path, path)
            for path in missing
        )
        if reference is not None:
            groups[reference] = paths
    else:
        sources = dict(bases.sources)
        context = ProjectConfigurationStore.context(root)
        if context.framework_path(CatalogImportsFile.PATH).is_file():
            from .repository_updates import _required_imports

            for imported in _required_imports(root).imports:
                for file in imported.files:
                    sources.setdefault(file.path, imported.source.ref)
        logical_skills = {
            destination: source
            for source, destination in contained_catalog_coordinates(root).items()
        }
        for path, ref in sources.items():
            if not ref.startswith("git:"):
                continue
            url, separator, revision = ref[4:].rpartition("@")
            if not separator:
                continue
            reference = historical(url, revision) if path in missing else None
            if reference is not None:
                coordinates = groups.setdefault(reference, set())
                coordinates.add(path)
                if path in logical_skills:
                    coordinates.add(logical_skills[path])
    wanted = {identity.uri for identity in missing.values()}
    for reference, paths in groups.items():
        try:
            recovered = reader(reference, tuple(sorted(paths)))
        except GitRepositoryLineageError:
            # Missing historical objects leave an explicit unresolved conflict.
            continue
        for content in recovered.values():
            if digest(content) in wanted:
                bases.retain(content)


def resolution_content(item, ours, theirs, resolutions, *, _observation=None):
    """Revalidate a clean merge or one explicitly accepted review before writing."""
    from .project_updates import ProjectUpdateError

    if item.classification is ProjectUpdateClassification.MERGEABLE:
        if ours is None or theirs is None or item.base_text is None:
            raise ProjectUpdateError(
                "project.update_merge_invalid", "merge inputs are unavailable"
            )
        base = item.base_text.encode()
        merged = (
            merge_text(base, ours, theirs)
            if _observation is None
            else merge_text(
                base,
                ours,
                theirs,
                maximum_output_bytes=_observation.reserve_merge(base, ours, theirs),
            )
        )
        if merged is None or merged.decode() != item.merged_text:
            raise ProjectUpdateError(
                "project.update_merge_invalid", "merge no longer matches the plan"
            )
        return merged
    review = resolutions.get(item.path)
    if review is None:
        return theirs
    if (
        item.classification is not ProjectUpdateClassification.CONFLICT
        or review.get("file_identity") != item.identity.to_dict()
    ):
        raise ProjectUpdateError(
            "project.update_resolution_stale", "review inputs changed; review again"
        )
    decision = review.get("decision")
    if decision == "keep-local":
        return ours
    if decision == "take-upstream":
        return theirs
    merged = review.get("merged_text")
    if decision != "merge" or not isinstance(merged, str) or "\0" in merged:
        raise ProjectUpdateError(
            "project.update_resolution_invalid", "review must provide valid merged text"
        )
    return merged.encode("utf-8")


def load_resolutions(path, files):
    from .project_updates import ProjectUpdateError

    if path is None:
        return {}
    try:
        source = Path(path)
        if source.stat().st_size > MAX_BYTES:
            raise ValueError("review exceeds byte limit")
        return parse_resolutions(source.read_bytes(), files)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ProjectUpdateError("project.update_resolution_invalid", str(exc)) from exc


def parse_resolutions(content: bytes, files):
    """``load_resolutions`` over already-held bytes (one read, one identity)."""
    from .project_updates import ProjectUpdateError

    try:
        if len(content) > MAX_BYTES:
            raise ValueError("review exceeds byte limit")
        value = json.loads(content)
        if isinstance(value, dict):
            value = value.get("result", value).get("conflict_reviews")
        if not isinstance(value, list):
            raise ValueError("expected conflict_reviews list or update JSON envelope")
        by_path = {item.path: item for item in files}
        selected = {}
        for review in value:
            if (
                not isinstance(review, dict)
                or review.get("schema")
                != "literate-ai/project-update-conflict-review@1"
            ):
                raise ValueError("unsupported review")
            relative = review.get("path")
            if relative not in by_path or relative in selected:
                raise ValueError("unknown or duplicate review path")
            item = by_path[relative]
            if (
                item.classification is not ProjectUpdateClassification.CONFLICT
                or review.get("file_identity") != item.identity.to_dict()
            ):
                raise ValueError("review inputs changed; review again")
            if review.get("decision") not in {"keep-local", "take-upstream", "merge"}:
                raise ValueError("unknown resolution decision")
            if (
                not isinstance(review.get("rationale"), str)
                or not review["rationale"].strip()
            ):
                raise ValueError("resolution rationale is required")
            if review["decision"] == "merge" and (
                not isinstance(review.get("merged_text"), str)
                or "\0" in review["merged_text"]
            ):
                raise ValueError("valid merged text is required")
            selected[relative] = review
        return selected
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise ProjectUpdateError("project.update_resolution_invalid", str(exc)) from exc


# OBSERVE outcome encoding: an update-base decode's complete value state.
observable_state(UpdateBases)

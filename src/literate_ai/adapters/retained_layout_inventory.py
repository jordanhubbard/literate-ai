"""Read-only, complete POSIX namespace observations for retained-layout planning.

This is an unfinished transition primitive, not execution or movement authority.
Legacy retained source scopes keep their existing wire format and pruning rules.
"""

from __future__ import annotations

import hashlib
import os
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from literate_ai.contracts.identity import ContentIdentity, canonical_identity
from literate_ai.contracts.retained_project import (
    RetainedProjectLimits,
    RetainedProjectManifest,
    RetainedProjectMember,
    RetainedProjectTreePolicy,
)

from .repository_orchestration import _worktree
from .retained_layout import (
    LEGACY_WRAPPER_COMPONENT,
    ResolvedRetainedLayout,
    RetainedLayoutError,
    RetainedLayoutSelection,
)
from .retained_project_inputs import (
    _directory_access,
    _HardlinkObservation,
    _inventory,
    _link_bytes,
    _root,
    _stamp,
    _stream,
)


@dataclass(frozen=True, slots=True)
class RetainedLayoutNamespace:
    """Exact observation, including modes and physical stamps outside the manifest.

    The manifest validates the complete alias graph across both file partitions.
    Its normalized execution modes do not replace the exact relocation modes.
    Shared ancestor directories are deliberately not assigned to either owner.
    """

    manifest: RetainedProjectManifest | None
    modes: tuple[tuple[str, int], ...]
    stamps: tuple[tuple[str, tuple[int, ...]], ...]
    root_stamp: tuple[int, ...]
    layout_identity: str
    limits: RetainedProjectLimits
    empty_roots: tuple[str, ...] = ()
    empty_directories: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.limits, RetainedProjectLimits):
            raise TypeError("Typed retained namespace bounds required")
        if self.manifest is not None and self.manifest.limits != self.limits:
            raise ValueError("Namespace and manifest bounds disagree")
        if self.manifest is not None and (self.empty_roots or self.empty_directories):
            raise ValueError(
                "Nonempty namespace cannot carry an empty-tree alternative"
            )

    @property
    def members(self) -> tuple[RetainedProjectMember, ...]:
        return () if self.manifest is None else self.manifest.members

    @property
    def roots(self) -> tuple[str, ...]:
        return self.empty_roots if self.manifest is None else self.manifest.roots

    @property
    def directories(self) -> tuple[str, ...]:
        return (
            self.empty_directories
            if self.manifest is None
            else self.manifest.directories
        )

    @property
    def identity(self) -> str:
        # Internal observation identity; this is neither an execution receipt nor
        # an extension to the legacy retained-project manifest wire format.
        return canonical_identity(
            {
                "kind": "retained-layout-namespace-observation",
                "layout_identity": self.layout_identity,
                "limits": self.limits.to_dict(),
                "root_stamp": self.root_stamp,
                "manifest": None if self.manifest is None else self.manifest.to_dict(),
                "empty_roots": self.empty_roots,
                "empty_directories": self.empty_directories,
                "modes": self.modes,
                "stamps": self.stamps,
            }
        ).uri


def observe_retained_root_namespace(
    project_root: Path,
    layout: ResolvedRetainedLayout,
    limits: RetainedProjectLimits,
) -> RetainedLayoutNamespace:
    """Observe every current input, including ignored files and future additions.

    Only a validated repository's direct Git administration is left in place.
    No caller-supplied directory exclusions or source allowlist are accepted.
    This POSIX foundation cannot yet qualify Windows or a relocation transaction.
    """

    root = _root(Path(project_root))
    if (
        layout.implementation_directory != "."
        or layout.implementation_root != root
        or layout.layout_identity is None
    ):
        raise RetainedLayoutError(
            "An explicit structurally resolved root layout is required"
        )
    selection = RetainedLayoutSelection.from_values(layout.wrapper_component, ".")
    if layout.wrapper_root != root.joinpath(*selection.wrapper_component.split("/")):
        raise RetainedLayoutError("Resolved wrapper coordinates disagree")
    return _observe_namespace(
        root,
        layout.framework_owned_paths,
        layout.layout_identity,
        limits,
        preserve_project_git_administration=True,
    )


def observe_retained_layout_namespace(
    project_root: Path,
    layout: ResolvedRetainedLayout,
    limits: RetainedProjectLimits,
) -> RetainedLayoutNamespace:
    """Observe the current implementation without granting transition authority.

    Directory placement captures the entire implementation, including ignored
    files and independent child metadata. Only repository-root placement leaves
    the validated enclosing project's Git administration outside the partition.
    Empty implementations retain actual directories/modes without inventing a
    manifest member or changing the legacy nonempty-manifest contract.
    """

    if layout.implementation_directory == ".":
        return observe_retained_root_namespace(project_root, layout, limits)
    project = _root(Path(project_root))
    selection = RetainedLayoutSelection.from_values(
        layout.wrapper_component, layout.implementation_directory
    )
    expected = project.joinpath(*selection.implementation_directory.split("/"))
    expected_wrapper = project.joinpath(*selection.wrapper_component.split("/"))
    if (
        layout.implementation_root != expected
        or layout.wrapper_root != expected_wrapper
        or layout.framework_owned_paths
    ):
        raise RetainedLayoutError("Resolved implementation coordinates disagree")
    if layout.layout_identity is None and (
        layout.wrapper_component != LEGACY_WRAPPER_COMPONENT
        or layout.implementation_directory
        != f"{LEGACY_WRAPPER_COMPONENT}/implementation"
    ):
        raise RetainedLayoutError("Nonlegacy layout requires a declaration identity")
    source = _root(expected)
    identity = (
        layout.layout_identity
        or canonical_identity(
            {
                "legacy_layout": {
                    "wrapper_component": layout.wrapper_component,
                    "implementation_directory": layout.implementation_directory,
                },
            }
        ).uri
    )
    return _observe_namespace(
        source,
        frozenset(),
        identity,
        limits,
        preserve_project_git_administration=False,
    )


def _observe_namespace(
    root: Path,
    owned: frozenset[str],
    layout_identity: str,
    limits: RetainedProjectLimits,
    *,
    preserve_project_git_administration: bool,
) -> RetainedLayoutNamespace:
    if os.name == "nt":
        raise RetainedLayoutError(
            "Retained topology observation requires a POSIX worker"
        )
    if not isinstance(limits, RetainedProjectLimits):
        raise TypeError("Typed retained namespace bounds required")
    ContentIdentity.parse_uri(layout_identity)
    root_before = _stamp(root.lstat())
    device = root_before[0]
    with _directory_access(root) as access:

        def roots() -> tuple[str, ...]:
            descriptor = access.directory(())[0] if access is not None else root
            names = []
            with os.scandir(descriptor) as entries:
                for entry in entries:
                    names.append(entry.name)
                    if len(names) > limits.max_entries:
                        raise RetainedLayoutError("Root namespace exceeds entry bound")
            return tuple(sorted(names))

        initial_roots = roots()
        git_stamp = None
        if ".git" in initial_roots and preserve_project_git_administration:
            if any(n != ".git" and n.casefold() == ".git" for n in initial_roots):
                raise RetainedLayoutError("Retained path aliases Git administration")
            _worktree(root)
            git_stat = (
                access.metadata(root / ".git") if access else (root / ".git").lstat()
            )
            if stat.S_ISREG(git_stat.st_mode) and git_stat.st_nlink != 1:
                raise RetainedLayoutError(
                    "Git administration marker is multiply linked"
                )
            git_stamp = _stamp(git_stat)
        selected_roots = tuple(
            n for n in initial_roots if n != ".git" or git_stamp is None
        )
        opening = {}
        topology = _HardlinkObservation()

        def observe(name, metadata):
            if metadata.st_dev != device:
                raise RetainedLayoutError(
                    "Root namespace crosses a filesystem boundary"
                )
            opening[name] = (*_stamp(metadata), metadata.st_nlink)
            topology.observe(name, metadata)

        names, directories = _inventory(
            root,
            selected_roots,
            limits.max_entries,
            allow_internal_symlinks=True,
            access=access,
            observe=observe,
        )
        aliases, _ = topology.finish()
        if not owned.issubset(names):
            raise RetainedLayoutError(
                "Framework partition omits a current regular file"
            )
        # Original inputs may retain case-sensitive spellings. An alias of a
        # framework file or its physical ancestor cannot form a second owner.
        framework_spelling = {}
        for name in owned:
            parts = name.split("/")
            for i in range(1, len(parts) + 1):
                prefix = "/".join(parts[:i])
                framework_spelling[unicodedata.normalize("NFC", prefix.casefold())] = (
                    prefix
                )
        for name in (*names, *directories):
            parts = name.split("/")
            for i in range(1, len(parts) + 1):
                prefix = "/".join(parts[:i])
                expected = framework_spelling.get(
                    unicodedata.normalize("NFC", prefix.casefold())
                )
                if expected is not None and expected != prefix:
                    raise RetainedLayoutError(
                        "Retained path aliases framework authority"
                    )
        members = []
        total = 0
        for name in names:
            metadata = opening[name]
            if name in owned and not stat.S_ISREG(metadata[2]):
                raise RetainedLayoutError(
                    "Framework partition requires direct regular files"
                )
            size, mode, digest = _stream(
                root, name, limits.max_file_bytes, access=access
            )
            total += size
            if total > limits.max_total_bytes:
                raise RetainedLayoutError("Root namespace exceeds total byte bound")
            target = None
            if stat.S_ISLNK(metadata[2]):
                target = _link_bytes(root, name, limits.max_file_bytes, access).decode(
                    "utf-8"
                )
                # The second read must describe the bytes whose digest was sealed.
                if hashlib.sha256(target.encode("utf-8")).hexdigest() != digest:
                    raise RetainedLayoutError(
                        "Retained alias changed during observation"
                    )
            members.append(
                RetainedProjectMember(
                    path=name,
                    size=size,
                    mode=mode,
                    sha256=digest,
                    role="framework" if name in owned else "retained",
                    symlink_target=target,
                    hardlink_target=aliases.get(name),
                )
            )
        manifest = (
            RetainedProjectManifest(
                roots=selected_roots,
                members=tuple(members),
                limits=limits,
                directories=directories,
                tree_policy=RetainedProjectTreePolicy(case_sensitive=True),
            )
            if members
            else None
        )
        by_path = {m.path: m for m in members}
        directory_roles: dict[str, set[str]] = {}
        for member in members:
            parent = member.path.rpartition("/")[0]
            while parent:
                directory_roles.setdefault(parent, set()).add(member.role)
                parent = parent.rpartition("/")[0]
        for member in members:
            if member.hardlink_target is not None:
                if member.role != by_path[member.hardlink_target].role:
                    raise RetainedLayoutError(
                        "Hardlink crosses the ownership partition"
                    )
            target = member.symlink_destination
            if target is None:
                continue
            # A directory alias includes all its descendants, including framework
            # files below an ancestor shared with retained inputs.
            target_roles = (
                {by_path[target].role}
                if target in by_path
                else directory_roles.get(target, set())
            )
            if target_roles and target_roles != {member.role}:
                raise RetainedLayoutError("Symlink crosses the ownership partition")
        closing = {}
        final_names, final_directories = _inventory(
            root,
            selected_roots,
            limits.max_entries,
            allow_internal_symlinks=True,
            access=access,
            observe=lambda n, s: closing.__setitem__(n, (*_stamp(s), s.st_nlink)),
        )
        if (final_names, final_directories, closing, roots()) != (
            names,
            directories,
            opening,
            initial_roots,
        ):
            raise RetainedLayoutError("Root namespace changed during observation")
        if git_stamp is not None:
            _worktree(root)
            current_git = (
                access.metadata(root / ".git") if access else (root / ".git").lstat()
            )
            if _stamp(current_git) != git_stamp:
                raise RetainedLayoutError(
                    "Git administration changed during observation"
                )
        if _stamp(root.lstat()) != root_before:
            raise RetainedLayoutError("Root directory changed during observation")
    return RetainedLayoutNamespace(
        manifest=manifest,
        modes=tuple((n, stat.S_IMODE(s[2])) for n, s in sorted(opening.items())),
        stamps=tuple(sorted(opening.items())),
        root_stamp=root_before,
        layout_identity=layout_identity,
        limits=limits,
        empty_roots=selected_roots if manifest is None else (),
        empty_directories=directories if manifest is None else (),
    )

"""Real Literate AI 1.3.1 legacy-layout projects, built offline from a pinned wheel.

The builder never imitates the 1.3.1 initializer. It installs the PUBLISHED
1.3.1 wheel into a private virtual environment and runs that wheel's own
``litai init`` and ``litai init --convert`` commands. Nothing is downloaded:

* the wheel must already be cached and must match the pinned sha256, which is
  the digest GitHub publishes for the v1.3.1 release asset;
* runtime dependencies come from a cached wheelhouse (``pip --no-index``);
* the framework parent that 1.3.1 ``init`` always records is resolved from a
  cached bare mirror of tag v1.3.1, verified against the pinned tag object and
  commit, which equals the git revision embedded in the wheel itself.

When Linux user namespaces are available every 1.3.1 command runs with no
network interface at all (``unshare -rn``).

Cache layout (``LITAI_LEGACY_131_CACHE``, default ``$OBJ_DIR/legacy-1.3.1``)::

    literate_ai-1.3.1-py3-none-any.whl
    wheelhouse-cp<major><minor>/*.whl
    framework-v1.3.1.git/

No binary archive is committed. A missing or mismatched cache is a typed
setup FAILURE (``LegacyCacheUnavailable``/``LegacyFixtureError``), never a
skip: these fixtures back required migration qualification.

Bootstrap the cache once (network needed only here)::

    python -m tests.support.legacy_131_projects bootstrap [CACHE]

It downloads the v1.3.1 wheel asset with ``gh release download`` and refuses
unless its sha256 equals ``WHEEL_SHA256`` (the GitHub release asset digest,
also shown by ``gh release view v1.3.1 --json assets``). It builds the
dependency wheelhouse for this interpreter with ``pip wheel`` from the wheel's
own pinned requirements, and creates the bare mirror by cloning tag v1.3.1 from
a local checkout (``--source``) or from GitHub, refusing unless the tag object
and commit equal ``TAG_OBJECT``/``FRAMEWORK_COMMIT``.

Recorded parents (evidence from the published 1.3.1 CLI, 2026-11-30): plain
``litai init`` (no ``--from``) records the framework repository
``https://github.com/jordanhubbard/literate-ai#v1.3.1`` as its one inherited
parent, and resolving that parent needs the network. 1.3.1 therefore has no
generated or converted shape WITHOUT a repository parent. The offline builder
passes the verified local mirror of the same tag as ``--from``, so the recorded
parent URL is that ``file://`` mirror, not GitHub. Shapes are labelled by
parent kind: ``framework-parent`` or ``derived-parent``.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

VERSION = "1.3.1"
WHEEL_NAME = "literate_ai-1.3.1-py3-none-any.whl"
WHEEL_SIZE = 3817215
# GitHub release asset digest for v1.3.1 (jordanhubbard/literate-ai).
WHEEL_SHA256 = "4b075b0b7727a11785a59359ccc3fc2de327baad46ec45350faeb66ddfc14c15"
TAG = "v1.3.1"
TAG_OBJECT = "9be76321cf6e619a894f49516a3654caed0f6f87"
FRAMEWORK_COMMIT = "87506c804210c46835723e11d1ca1c6cae0f496c"
MIRROR_NAME = "framework-v1.3.1.git"

# The legacy observer bounds (project_layout_planning._MAX_ENTRIES / 64 MiB).
LARGE_TREE_ENTRIES = 8192 + 256
LARGE_TREE_BYTES = 64 * 1024 * 1024 + 1024 * 1024


class LegacyFixtureError(RuntimeError):
    """The pinned cache is invalid, or a fixture step failed."""


class LegacyCacheUnavailable(LegacyFixtureError):
    """The pinned offline 1.3.1 cache has not been bootstrapped on this host."""


def cache_directory() -> Path:
    configured = os.environ.get("LITAI_LEGACY_131_CACHE")
    if configured:
        return Path(configured).absolute()
    obj_dir = os.environ.get("OBJ_DIR")
    base = Path(obj_dir) if obj_dir else Path(__file__).resolve().parents[2] / "_build"
    return (base / "legacy-1.3.1").absolute()


def wheelhouse_directory(cache: Path | None = None) -> Path:
    cache = cache_directory() if cache is None else cache
    return cache / f"wheelhouse-cp{sys.version_info[0]}{sys.version_info[1]}"


def cache_unavailable_reason(cache: Path | None = None) -> str | None:
    """Return why the offline cache cannot be used, or None when it is present."""
    cache = cache_directory() if cache is None else cache
    missing = [
        str(path)
        for path in (
            cache / WHEEL_NAME,
            wheelhouse_directory(cache),
            cache / MIRROR_NAME,
        )
        if not path.exists()
    ]
    if missing:
        return (
            "published literate-ai 1.3.1 fixture cache is absent (set "
            "LITAI_LEGACY_131_CACHE or run: python -m "
            "tests.support.legacy_131_projects bootstrap); missing: "
            + ", ".join(missing)
        )
    if shutil.which("git") is None:
        return "git is unavailable for 1.3.1 fixture projects"
    return None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _git(*args: str, cwd: Path | None = None, env=None) -> str:
    result = subprocess.run(
        ("git", *args),
        cwd=cwd,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise LegacyFixtureError(
            f"git {' '.join(args)} failed: {result.stderr.strip()[-2000:]}"
        )
    return result.stdout.strip()


def verify_cache(cache: Path | None = None) -> Path:
    """Refuse unless the cached wheel and mirror match the pinned release."""
    cache = cache_directory() if cache is None else cache
    reason = cache_unavailable_reason(cache)
    if reason is not None:
        raise LegacyCacheUnavailable(reason)
    wheel = cache / WHEEL_NAME
    if wheel.is_symlink() or not wheel.is_file():
        raise LegacyFixtureError("cached 1.3.1 wheel must be a regular file")
    actual = _sha256(wheel)
    if actual != WHEEL_SHA256 or wheel.stat().st_size != WHEEL_SIZE:
        raise LegacyFixtureError(
            f"cached 1.3.1 wheel sha256 {actual} does not match the pinned "
            f"published digest {WHEEL_SHA256}"
        )
    with zipfile.ZipFile(wheel) as archive:
        origin = json.loads(archive.read("literate_ai/_distribution_origin.json"))
    if origin.get("git_revision") != FRAMEWORK_COMMIT:
        raise LegacyFixtureError("pinned wheel embeds an unexpected git revision")
    mirror = cache / MIRROR_NAME
    if _git("--git-dir", str(mirror), "rev-parse", f"refs/tags/{TAG}") != TAG_OBJECT:
        raise LegacyFixtureError("cached framework mirror tag object differs")
    commit = _git("--git-dir", str(mirror), "rev-parse", f"{TAG}^{{commit}}")
    if commit != FRAMEWORK_COMMIT:
        raise LegacyFixtureError("cached framework mirror tag commit differs")
    return cache


def _network_isolation() -> tuple[str, ...]:
    unshare = shutil.which("unshare")
    if unshare is None:
        return ()
    probe = subprocess.run(
        (unshare, "-rn", "true"), check=False, capture_output=True, timeout=30
    )
    return (unshare, "-rn") if probe.returncode == 0 else ()


@dataclass(frozen=True)
class LegacyProject:
    """One project produced by the real 1.3.1 CLI."""

    shape: str
    root: Path
    result: dict
    git_toplevel: Path | None
    # Git topology of ``topology_base`` captured immediately BEFORE the 1.3.1
    # CLI call, after any deliberate application or repository preparation.
    topology_base: Path
    git_before: tuple[str, ...]

    def read_json(self, relative: str) -> dict:
        return json.loads((self.root / relative).read_text(encoding="utf-8"))

    @property
    def lift_shift(self) -> dict | None:
        path = self.root / ".literate/legacy-lift-shift.json"
        return json.loads(path.read_text("utf-8")) if path.is_file() else None


@dataclass(frozen=True)
class Refusal:
    """A shape the 1.3.1 CLI itself refused, with its own typed error."""

    shape: str
    returncode: int
    error: dict | None
    stderr: str


# Variables a platform needs for subprocesses (Python, pip, Git) to start and
# resolve executables. Values are inherited; nothing host-specific is recorded.
_WINDOWS_REQUIRED = (
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)


def _platform_environment(home: Path, work: Path) -> dict[str, str]:
    """Return the isolated base environment the current platform requires.

    Windows processes need SystemRoot, PATHEXT, ComSpec and friends, and use
    TEMP/TMP and USERPROFILE/APPDATA where POSIX uses TMPDIR and HOME; those
    are redirected into the private work directory. POSIX needs nothing
    beyond the common variables set by the caller.
    """
    if os.name != "nt":
        return {}
    environment = {
        key: os.environ[key]
        for key in _WINDOWS_REQUIRED
        if os.environ.get(key) is not None
    }
    environment.update(
        TEMP=str(work),
        TMP=str(work),
        USERPROFILE=str(home),
        APPDATA=str(home / "AppData" / "Roaming"),
        LOCALAPPDATA=str(home / "AppData" / "Local"),
    )
    return environment


class Legacy131Environment:
    """A private venv holding the pinned 1.3.1 wheel, with an isolated HOME."""

    def __init__(self, work: Path, cache: Path | None = None):
        self.cache = verify_cache(cache)
        self.work = Path(work).absolute()
        self.work.mkdir(parents=True, exist_ok=True)
        self.home = self.work / "home"
        self.home.mkdir(exist_ok=True)
        self.venv = self.work / "venv-1.3.1"
        self.isolation = _network_isolation()
        self.env = {
            **_platform_environment(self.home, self.work),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home),
            "TMPDIR": str(self.work),
            "LANG": "C.UTF-8",
            "LITAI_NO_SELF_UPDATE": "1",
            "PIP_NO_INDEX": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "GIT_CONFIG_NOSYSTEM": "1",
            # No repository above the private work directory can leak in.
            "GIT_CEILING_DIRECTORIES": str(self.work.parent),
            "GIT_AUTHOR_NAME": "Legacy Fixture",
            "GIT_AUTHOR_EMAIL": "legacy-fixture@example.invalid",
            "GIT_COMMITTER_NAME": "Legacy Fixture",
            "GIT_COMMITTER_EMAIL": "legacy-fixture@example.invalid",
            "GIT_AUTHOR_DATE": "2026-10-29T12:00:00Z",
            "GIT_COMMITTER_DATE": "2026-10-29T12:00:00Z",
        }
        for key, value in (
            ("init.defaultBranch", "main"),
            # No detached auto-gc/maintenance may still write into a fixture
            # repository while the test removes it.
            ("gc.auto", "0"),
            ("gc.autoDetach", "false"),
            ("maintenance.auto", "false"),
        ):
            _git("config", "--global", key, value, env=self.env)
        self._install()

    @property
    def python(self) -> Path:
        scripts = "Scripts" if os.name == "nt" else "bin"
        return self.venv / scripts / ("python.exe" if os.name == "nt" else "python")

    def _install(self) -> None:
        subprocess.run(
            (sys.executable, "-m", "venv", str(self.venv)),
            check=True,
            capture_output=True,
            env=self.env,
        )
        installed = subprocess.run(
            (
                str(self.python),
                "-m",
                "pip",
                "install",
                "--quiet",
                "--no-index",
                "--only-binary",
                ":all:",
                "--find-links",
                str(wheelhouse_directory(self.cache)),
                str(self.cache / WHEEL_NAME),
            ),
            check=False,
            capture_output=True,
            text=True,
            env=self.env,
        )
        if installed.returncode != 0:
            raise LegacyFixtureError(
                "offline 1.3.1 install failed: " + installed.stderr[-2000:]
            )
        # Re-verify the bytes after install: the cache must not change under us.
        if _sha256(self.cache / WHEEL_NAME) != WHEEL_SHA256:
            raise LegacyFixtureError("cached 1.3.1 wheel changed during install")
        version = self.litai("--version", json_output=False)
        if not version.stdout.startswith(f"litai {VERSION} "):
            raise LegacyFixtureError("private venv does not run litai 1.3.1")

    @property
    def framework_url(self) -> str:
        return (self.cache / MIRROR_NAME).as_uri() + "#" + TAG

    def litai(self, *args: str, cwd: Path | None = None, json_output=True):
        command = (
            *self.isolation,
            str(self.python),
            "-m",
            "literate_ai.cli",
            *(("--json",) if json_output else ()),
            *args,
        )
        return subprocess.run(
            command,
            cwd=cwd or self.work,
            check=False,
            capture_output=True,
            text=True,
            env=self.env,
            timeout=1800,
        )

    # -- Fixture steps that are NOT framework imitation: application content and
    # -- Git history, which a real user would own. Topology is never changed
    # -- implicitly: only git_init() creates a repository.

    def git_init(self, root: Path) -> None:
        root.mkdir(parents=True, exist_ok=True)
        if (root / ".git").exists():
            raise LegacyFixtureError(f"{root} is already a Git repository")
        _git("init", "-q", str(root), env=self.env)

    def commit(self, toplevel: Path, message: str) -> None:
        """Commit everything in an EXISTING repository whose toplevel is given."""
        if self.toplevel(toplevel) != toplevel.resolve():
            raise LegacyFixtureError(f"{toplevel} is not an existing Git toplevel")
        _git("add", "-A", cwd=toplevel, env=self.env)
        _git("commit", "-q", "--allow-empty", "-m", message, cwd=toplevel, env=self.env)

    def toplevel(self, root: Path) -> Path | None:
        try:
            return Path(_git("rev-parse", "--show-toplevel", cwd=root, env=self.env))
        except LegacyFixtureError:
            return None

    @staticmethod
    def git_directories(start: Path) -> tuple[str, ...]:
        """Every ``.git`` entry under ``start`` (relative), for topology checks."""
        return tuple(
            sorted(
                path.relative_to(start).as_posix()
                for path in start.rglob(".git")
                if path.parent.name != ".git"
            )
        )

    def topology_base(self, root: Path) -> Path:
        """The enclosing Git toplevel, or the project root when there is none."""
        probe = root
        while not probe.exists():
            probe = probe.parent
        top = self.toplevel(probe)
        return root if top is None else top

    def _init(self, shape: str, root: Path, *args: str) -> LegacyProject | Refusal:
        base = self.topology_base(root)
        before = self.git_directories(base) if base.exists() else ()
        completed = self.litai("init", *args, str(root))
        try:
            document = json.loads(completed.stdout)
        except ValueError:
            document = None
        if completed.returncode != 0 or not (document or {}).get("ok"):
            return Refusal(
                shape,
                completed.returncode,
                (document or {}).get("error"),
                completed.stderr[-4000:],
            )
        return LegacyProject(
            shape, root, document["result"], self.toplevel(root), base, before
        )

    def _parent(self, parent: LegacyProject | None) -> tuple[str, str]:
        if parent is None:
            return self.framework_url, "framework-parent"
        if parent.git_toplevel != parent.root.resolve():
            raise LegacyFixtureError("a derived parent must be its own Git toplevel")
        revision = _git("rev-parse", "HEAD", cwd=parent.root, env=self.env)
        return parent.root.as_uri() + "#" + revision, "derived-parent"

    def _committed(self, project, toplevel: Path | None, message: str):
        if isinstance(project, Refusal) or toplevel is None:
            return project
        self.commit(toplevel, message)
        return project

    def generated(self, root: Path, *, parent: LegacyProject | None = None):
        """``litai init`` into a fresh Git repository, then commit the result."""
        url, kind = self._parent(parent)
        self.git_init(root)
        project = self._init(f"generated/{kind}", root, "--from", url)
        return self._committed(project, root, f"1.3.1 generated {kind} fixture")

    def generated_without_git(self, root: Path):
        """``litai init`` into a plain directory; no repository is ever created."""
        return self._init(
            "generated/framework-parent/no-git", root, "--from", self.framework_url
        )

    def converted(self, root: Path, *, parent: LegacyProject | None = None):
        """``litai init --convert`` of a committed application at a Git toplevel."""
        url, kind = self._parent(parent)
        self.git_init(root)
        write_legacy_application(root)
        self.commit(root, "legacy application before conversion")
        project = self._init(f"converted/{kind}", root, "--convert", "--from", url)
        return self._committed(project, root, f"1.3.1 converted {kind} fixture")

    def converted_without_git(self, root: Path):
        """``litai init --convert`` of an application that is not under Git."""
        write_legacy_application(root)
        return self._init(
            "converted/framework-parent/no-git",
            root,
            "--convert",
            "--from",
            self.framework_url,
        )

    def _outer(self, outer: Path) -> None:
        self.git_init(outer)
        (outer / "README.md").write_text("# Outer monorepo\n", "utf-8")
        sibling = outer / "services/other/main.py"
        sibling.parent.mkdir(parents=True, exist_ok=True)
        sibling.write_text("print('sibling')\n", "utf-8")

    def monorepo_subproject(self, outer: Path, relative: str = "services/app"):
        """``litai init`` in a directory below an existing outer Git toplevel."""
        self._outer(outer)
        self.commit(outer, "outer monorepo")
        project = self._init(
            "generated/framework-parent/git-subdirectory",
            outer / relative,
            "--from",
            self.framework_url,
        )
        return self._committed(project, outer, "1.3.1 monorepo subproject fixture")

    def converted_subproject(self, outer: Path, relative: str = "services/app"):
        """``litai init --convert`` of a committed application below the toplevel."""
        self._outer(outer)
        write_legacy_application(outer / relative)
        self.commit(outer, "outer monorepo with legacy application")
        project = self._init(
            "converted/framework-parent/git-subdirectory",
            outer / relative,
            "--convert",
            "--from",
            self.framework_url,
        )
        return self._committed(project, outer, "1.3.1 converted subproject fixture")

    def inherited_with_overlays(self, root: Path, parent: LegacyProject):
        """A child of ``parent`` with a local edit to its inherited catalog."""
        url, _kind = self._parent(parent)
        self.git_init(root)
        child = self._init("generated/derived-parent/overlays", root, "--from", url)
        if isinstance(child, Refusal):
            return child
        imports = child.read_json(".literate/imports.json")
        inherited = sorted(
            entry["path"]
            for item in imports.get("imports", ())
            for entry in item.get("files", ())
            if entry["path"].endswith(".md")
        )
        if not inherited:
            raise LegacyFixtureError("1.3.1 child recorded no inherited catalog")
        overlay = root / inherited[0]
        overlay.write_text(
            overlay.read_text("utf-8") + "\n<!-- local overlay -->\n", "utf-8"
        )
        local = root / "skills/local-overlay/SKILL.md"
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_text("# Local overlay skill\n", "utf-8")
        self.commit(root, "1.3.1 inherited catalog with local overlays")
        return LegacyProject(
            child.shape,
            root,
            {
                **child.result,
                "overlay_paths": [inherited[0], "skills/local-overlay/SKILL.md"],
            },
            child.git_toplevel,
            child.topology_base,
            child.git_before,
        )

    def large_application(self, root: Path):
        """A generated project with an application tree beyond the legacy bounds."""
        self.git_init(root)
        project = self._init(
            "generated/framework-parent/large-application",
            root,
            "--from",
            self.framework_url,
        )
        if isinstance(project, Refusal):
            return project
        write_large_tree(root / "application")
        self.commit(root, "1.3.1 large application tree fixture")
        return project


def write_legacy_application(root: Path) -> None:
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "Makefile").write_text(
        "all: build\n"
        "build:\n\tpython3 -c \"print('build')\"\n"
        "test:\n\tpython3 -c \"print('test')\"\n"
        ".PHONY: all build test\n",
        "utf-8",
    )
    (root / "src/main.py").write_text("print('legacy application')\n", "utf-8")
    (root / "README.md").write_text("# Legacy application\n", "utf-8")


def write_large_tree(
    root: Path, *, entries=LARGE_TREE_ENTRIES, total_bytes=LARGE_TREE_BYTES
) -> tuple[int, int]:
    """Write >8,192 files and >64 MiB of deterministic application data."""
    written = 0
    for index in range(entries):
        path = root / f"d{index // 256:03d}" / f"f{index:05d}.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        content = f"application file {index}\n".encode()
        path.write_bytes(content)
        written += len(content)
    remaining = max(0, total_bytes - written)
    block = hashlib.sha256(b"legacy-131-large-tree").digest() * 2048
    with (root / "assets.bin").open("wb") as handle:
        while remaining:
            chunk = block[: min(len(block), remaining)]
            handle.write(chunk)
            remaining -= len(chunk)
    files = entries + 1
    return files, max(total_bytes, written)


def bootstrap(cache: Path, *, source: Path | None = None) -> Path:
    """Populate the offline cache once; refuse any byte that is not pinned."""
    cache.mkdir(parents=True, exist_ok=True)
    wheel = cache / WHEEL_NAME
    if not wheel.exists():
        subprocess.run(
            (
                "gh",
                "release",
                "download",
                TAG,
                "-R",
                "jordanhubbard/literate-ai",
                "-p",
                WHEEL_NAME,
                "-D",
                str(cache),
            ),
            check=True,
        )
    if _sha256(wheel) != WHEEL_SHA256:
        wheel.unlink()
        raise LegacyFixtureError("downloaded 1.3.1 wheel does not match the pin")
    wheelhouse = wheelhouse_directory(cache)
    if not wheelhouse.exists():
        with zipfile.ZipFile(wheel) as archive:
            metadata = archive.read("literate_ai-1.3.1.dist-info/METADATA").decode()
        requirements = [
            line.split(":", 1)[1].strip()
            for line in metadata.splitlines()
            if line.startswith("Requires-Dist:") and "extra ==" not in line
        ]
        subprocess.run(
            (sys.executable, "-m", "pip", "wheel", "-q", "-w", str(wheelhouse))
            + tuple(requirements),
            check=True,
        )
    mirror = cache / MIRROR_NAME
    if not mirror.exists():
        origin = (
            str(Path(source).absolute())
            if source is not None
            else "https://github.com/jordanhubbard/literate-ai.git"
        )
        _git(
            "clone",
            "-q",
            "--bare",
            "--no-local",
            "--single-branch",
            "--branch",
            TAG,
            origin,
            str(mirror),
        )
    return verify_cache(cache)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("action", choices=("bootstrap", "verify"))
    parser.add_argument("cache", nargs="?", type=Path, default=None)
    parser.add_argument("--source", type=Path, default=None)
    arguments = parser.parse_args()
    target = arguments.cache or cache_directory()
    if arguments.action == "bootstrap":
        bootstrap(target, source=arguments.source)
    else:
        verify_cache(target)
    print(json.dumps({"cache": str(target), "wheel_sha256": WHEEL_SHA256}))


SELF_AUTHORING_FILES = (
    "literate.project.json",
    ".literate/repository-lineage.json",
    ".literate/repository-parent.json",
    "SKILL.md",
)


def framework_self_authoring_checkout(root: Path, source: Path | None = None) -> Path:
    """A checkout shaped like the framework repository itself (cache-independent).

    It carries the framework's own manifest and ``.literate/`` lineage records,
    but no initialization origin or baseline, exactly like the authoring
    checkout. Bytes are copied from the framework source tree, never invented.
    """
    source = Path(__file__).resolve().parents[2] if source is None else source
    for relative in SELF_AUTHORING_FILES:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((source / relative).read_bytes())
    for relative in (
        ".literate/initialization-origin.json",
        ".literate/initialization-baseline.json",
    ):
        if (source / relative).exists() or (root / relative).exists():
            raise LegacyFixtureError("framework checkout must not be initialized")
    return root

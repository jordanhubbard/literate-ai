"""Contained tar links retain their executable location without gaining traversal."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath

from literate_ai.adapters import host_install
from literate_ai.adapters.host_install import HostInstallError
from literate_ai.bootstrap.host_install_requirements import HostManagedArtifact


def _link(name: str, target: str, *, hard: bool = False) -> tarfile.TarInfo:
    member = tarfile.TarInfo(name)
    member.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
    member.linkname = target
    return member


def _file(bundle: tarfile.TarFile, name: str, content: bytes) -> None:
    member = tarfile.TarInfo(name)
    member.size = len(content)
    member.mode = 0o755
    bundle.addfile(member, io.BytesIO(content))


def _managed_artifact(
    archive: Path,
    *,
    executable_path: str,
    path_entries: tuple[str, ...],
    required_runtime_paths: tuple[str, ...] = (),
) -> HostManagedArtifact:
    return HostManagedArtifact(
        "urn:test:archive-normalization",
        "fixture executable",
        "1.0.0",
        ("codex",),
        "https://example.invalid/bundle.tar.gz",
        "sha256",
        hashlib.sha256(archive.read_bytes()).hexdigest(),
        "tar.gz",
        "bundle",
        path_entries,
        executable_path,
        "tool",
        required_runtime_paths=required_runtime_paths,
    )


class HostInstallArchiveLinkTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_normalized_symbolic_primary_stays_contained_after_publication(self):
        for declared, entries in (("bin/tool", (".",)), ("tool", ("bin",))):
            with self.subTest(declared=declared, entries=entries):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    physical = root / "physical"
                    physical.mkdir()
                    alias = root / "alias"
                    alias.symlink_to(physical, target_is_directory=True)
                    archive = root / "bundle.tar.gz"
                    with tarfile.open(archive, "w:gz") as bundle:
                        link = (
                            "../lib/main" if declared.startswith("bin/") else "lib/main"
                        )
                        bundle.addfile(_link("bundle/" + declared, link))
                        _file(bundle, "bundle/lib/main", b"intended executable")
                        _file(bundle, "bundle/bin/lib/main", b"wrong executable")
                    artifact = _managed_artifact(
                        archive, executable_path=declared, path_entries=entries
                    )
                    tools = alias / "tools"
                    outside = tools / "codex/lib/main"
                    outside.parent.mkdir(parents=True)
                    outside.write_bytes(b"outside sentinel")
                    outside.chmod(0o600)
                    installed = host_install._install_managed_artifact(
                        artifact,
                        tool_root=tools,
                        downloader=lambda _url, path, archive=archive: shutil.copy2(
                            archive, path
                        ),
                    )
                    self.assertEqual(outside.read_bytes(), b"outside sentinel")
                    self.assertEqual(outside.stat().st_mode & 0o777, 0o600)
                    executable = host_install._artifact_executable_target(
                        installed, artifact
                    )
                    self.assertTrue(executable.is_symlink())
                    self.assertEqual(
                        executable.resolve(), (installed / "lib/main").resolve()
                    )
                    self.assertTrue(
                        executable.resolve().is_relative_to(installed.resolve())
                    )
                    self.assertTrue((installed / declared).is_symlink())
                    self.assertTrue(
                        host_install._artifact_manifest_matches(installed, artifact)
                    )

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_safe_same_parent_cached_link_remains_usable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.addfile(_link("bundle/bin/versioned-tool", "../lib/main"))
                _file(bundle, "bundle/lib/main", b"intended executable")
            artifact = _managed_artifact(
                archive, executable_path="bin/versioned-tool", path_entries=("bin",)
            )
            tools = root / "tools"
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=tools,
                downloader=lambda _url, path: shutil.copy2(archive, path),
            )
            (installed / "bin/versioned-tool").unlink(missing_ok=True)
            self.assertTrue(
                host_install._artifact_manifest_matches(installed, artifact)
            )

            def forbidden(_url, _path):
                self.fail("a valid cached executable must not be downloaded again")

            self.assertEqual(
                host_install._install_managed_artifact(
                    artifact, tool_root=tools, downloader=forbidden
                ),
                installed,
            )
            self.assertEqual(
                (installed / "bin/tool").read_bytes(), b"intended executable"
            )

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_safe_sibling_cached_link_remains_usable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.addfile(_link("bundle/sbin/versioned-tool", "../lib/main"))
                _file(bundle, "bundle/lib/main", b"intended executable")
            artifact = _managed_artifact(
                archive, executable_path="sbin/versioned-tool", path_entries=("bin",)
            )
            tools = root / "tools"
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=tools,
                downloader=lambda _url, path: shutil.copy2(archive, path),
            )
            (installed / "sbin/versioned-tool").unlink(missing_ok=True)
            self.assertTrue(
                host_install._artifact_manifest_matches(installed, artifact)
            )

            def forbidden(_url, _path):
                self.fail("a valid legacy sibling link must remain a cache hit")

            self.assertEqual(
                host_install._install_managed_artifact(
                    artifact, tool_root=tools, downloader=forbidden
                ),
                installed,
            )
            self.assertEqual(
                (installed / "bin/tool").read_bytes(), b"intended executable"
            )

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_cached_declared_link_must_not_be_dangling(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.addfile(_link("bundle/sbin/versioned-tool", "../lib/main"))
                _file(bundle, "bundle/lib/main", b"intended executable")
            artifact = _managed_artifact(
                archive, executable_path="sbin/versioned-tool", path_entries=("bin",)
            )
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=root / "tools",
                downloader=lambda _url, path: shutil.copy2(archive, path),
            )
            declared = installed / "sbin/versioned-tool"
            declared.unlink()
            declared.symlink_to("../lib/missing")
            self.assertFalse(
                host_install._artifact_manifest_matches(installed, artifact)
            )
            self.assertTrue(declared.is_symlink())
            self.assertEqual(
                (installed / "bin/tool").read_bytes(), b"intended executable"
            )

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_cached_link_cannot_escape_and_reenter_artifact_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.addfile(_link("bundle/a/b/source", "../../lib/main"))
                _file(bundle, "bundle/lib/main", b"intended executable")
            artifact = _managed_artifact(
                archive, executable_path="a/b/source", path_entries=(".",)
            )
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=root / "tools",
                downloader=lambda _url, path: shutil.copy2(archive, path),
            )
            executable = installed / "tool"
            executable.unlink()
            executable.symlink_to(
                f"../../{installed.parent.name}/{installed.name}/lib/main"
            )
            self.assertEqual(executable.resolve(), (installed / "lib/main").resolve())
            self.assertFalse(
                host_install._artifact_manifest_matches(installed, artifact)
            )

    def test_regular_archive_primary_retains_original_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                _file(bundle, "bundle/bin/versioned-tool", b"original executable")
            artifact = _managed_artifact(
                archive,
                executable_path="bin/versioned-tool",
                path_entries=("bin",),
                required_runtime_paths=("bin/versioned-tool",),
            )
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=root / "tools",
                downloader=lambda _url, path, archive=archive: shutil.copy2(
                    archive, path
                ),
            )
            for relative in ("bin/versioned-tool", "bin/tool"):
                path = installed / relative
                self.assertEqual(path.read_bytes(), b"original executable")
                self.assertFalse(path.is_symlink())
                self.assertEqual(path.stat().st_nlink, 1)
            self.assertTrue(
                host_install._artifact_manifest_matches(installed, artifact)
            )

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_regular_primary_normalization_preserves_companion_link(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.addfile(_link("bundle/bin/companion", "versioned-tool"))
                _file(bundle, "bundle/bin/versioned-tool", b"original executable")
            artifact = _managed_artifact(
                archive,
                executable_path="bin/versioned-tool",
                path_entries=("bin",),
                required_runtime_paths=("bin/companion",),
            )
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=root / "tools",
                downloader=lambda _url, path, archive=archive: shutil.copy2(
                    archive, path
                ),
            )
            companion = installed / "bin/companion"
            self.assertTrue(companion.is_symlink())
            self.assertEqual(companion.read_bytes(), b"original executable")
            self.assertEqual(
                companion.resolve(), (installed / "bin/versioned-tool").resolve()
            )
            self.assertTrue(
                host_install._artifact_manifest_matches(installed, artifact)
            )

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_cached_relocated_link_cannot_adopt_outside_or_wrong_in_root_file(self):
        for escaping in (True, False):
            with self.subTest(escaping=escaping):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    archive = root / "bundle.tar.gz"
                    with tarfile.open(archive, "w:gz") as bundle:
                        bundle.addfile(_link("bundle/tool", "lib/main"))
                        _file(bundle, "bundle/lib/main", b"intended executable")
                        _file(bundle, "bundle/bin/lib/main", b"wrong executable")
                    artifact = _managed_artifact(
                        archive, executable_path="tool", path_entries=("bin",)
                    )
                    tools = root / "tools"
                    installed = host_install._install_managed_artifact(
                        artifact,
                        tool_root=tools,
                        downloader=lambda _url, path, archive=archive: shutil.copy2(
                            archive, path
                        ),
                    )
                    outside = root / "outside"
                    outside.write_bytes(b"outside sentinel")
                    outside.chmod(0o600)
                    (installed / "tool").unlink(missing_ok=True)
                    executable = installed / "bin/tool"
                    executable.unlink()
                    executable.symlink_to(outside if escaping else "lib/main")
                    self.assertFalse(
                        host_install._artifact_manifest_matches(installed, artifact)
                    )
                    with self.assertRaises(HostInstallError) as raised:
                        host_install._install_managed_artifact(
                            artifact,
                            tool_root=tools,
                            downloader=lambda _url, path, archive=archive: shutil.copy2(
                                archive, path
                            ),
                        )
                    self.assertEqual(
                        raised.exception.code,
                        "host-install.artifact-destination-conflict",
                    )
                    self.assertEqual(outside.read_bytes(), b"outside sentinel")
                    self.assertEqual(outside.stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_cached_required_runtime_link_cannot_escape_artifact_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                _file(bundle, "bundle/tool", b"primary executable")
                _file(bundle, "bundle/lib/module", b"runtime member")
            artifact = _managed_artifact(
                archive,
                executable_path="tool",
                path_entries=(".",),
                required_runtime_paths=("lib/module",),
            )
            installed = host_install._install_managed_artifact(
                artifact,
                tool_root=root / "tools",
                downloader=lambda _url, path, archive=archive: shutil.copy2(
                    archive, path
                ),
            )
            outside = root / "outside"
            outside.write_bytes(b"outside runtime")
            member = installed / "lib/module"
            member.unlink()
            member.symlink_to(outside)
            self.assertFalse(
                host_install._artifact_manifest_matches(installed, artifact)
            )
            self.assertEqual(outside.read_bytes(), b"outside runtime")

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_normalization_preserves_foreign_dangling_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                _file(bundle, "bundle/source", b"original executable")
            artifact = _managed_artifact(
                archive, executable_path="source", path_entries=(".",)
            )
            staging = root / "staging"
            staging.mkdir()
            host_install._extract_tar(archive, "bundle", staging, mode="r:gz")
            outside = root / "missing-outside"
            target = staging / "tool"
            target.symlink_to(outside)
            with self.assertRaises(HostInstallError) as raised:
                host_install._normalize_artifact_executable(staging, artifact)
            self.assertEqual(
                raised.exception.code, "host-install.artifact-executable-conflict"
            )
            self.assertTrue(target.is_symlink())
            self.assertFalse(outside.exists())
            self.assertEqual((staging / "source").read_bytes(), b"original executable")

    def test_symbolic_link_normalizes_within_its_stripped_root(self):
        self.assertEqual(
            host_install._tar_link_target(
                _link("bundle/bin/npm", "../lib/node_modules/npm/bin/npm-cli.js"),
                "bundle",
            ),
            PurePosixPath("lib/node_modules/npm/bin/npm-cli.js"),
        )

    def test_hard_link_is_relative_to_archive_root(self):
        self.assertEqual(
            host_install._tar_link_target(
                _link("bundle/bin/tool", "bundle/lib/../lib/main", hard=True),
                "bundle",
            ),
            PurePosixPath("lib/main"),
        )

    def test_link_targets_cannot_leave_prefix_even_if_they_reenter(self):
        cases = (
            _link("bundle/bin/tool", "/outside"),
            _link("bundle/bin/tool", "../../outside"),
            _link("bundle/bin/tool", "../../bundle/lib/main"),
            _link("bundle/bin/tool", "..\\..\\outside"),
            _link("bundle/bin/tool", "elsewhere/main", hard=True),
            _link("bundle/bin/tool", "bundle/../bundle/lib/main", hard=True),
        )
        for member in cases:
            with self.subTest(target=member.linkname, type=member.type):
                with self.assertRaises(HostInstallError):
                    host_install._tar_link_target(member, "bundle")

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_parent_relative_executable_keeps_module_location(self):
        self._assert_executable_link("bin/tool", "../lib/main.py")

    @unittest.skipIf(os.name == "nt", "Native POSIX tar links; Windows tools use zip")
    def test_executable_link_is_not_flattened_into_a_copy(self):
        self._assert_executable_link("tool", "lib/main.py")

    def _assert_executable_link(self, name: str, target: str) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            destination = root / "installed"
            destination.mkdir()
            with tarfile.open(archive, "w:gz") as bundle:
                # Forward references must work; no symlink exists while files extract.
                bundle.addfile(_link("bundle/alias", name))
                bundle.addfile(_link("bundle/" + name, target))
                _file(
                    bundle,
                    "bundle/lib/main.py",
                    b"from pathlib import Path\n"
                    b"print((Path(__file__).resolve().parent / 'module.txt')"
                    b".read_text())\n",
                )
                _file(bundle, "bundle/lib/module.txt", b"original module location")
            host_install._extract_tar(archive, "bundle", destination, mode="r:gz")
            executable = destination / name
            self.assertTrue(executable.is_symlink())
            self.assertEqual(executable.resolve(), destination / "lib/main.py")
            completed = subprocess.run(
                [sys.executable, str(destination / "alias")],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout.strip(), "original module location")

    def test_hard_link_forward_reference_keeps_file_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            destination = root / "installed"
            destination.mkdir()
            with tarfile.open(archive, "w:gz") as bundle:
                bundle.addfile(_link("bundle/tool", "bundle/lib/main", hard=True))
                _file(bundle, "bundle/lib/main", b"original content")
            host_install._extract_tar(archive, "bundle", destination, mode="r:gz")
            self.assertEqual((destination / "tool").read_bytes(), b"original content")

    def test_missing_and_cyclic_file_links_are_refused(self):
        for links in (
            (_link("bundle/a", "missing"),),
            (_link("bundle/a", "b"), _link("bundle/b", "a")),
        ):
            with self.subTest(targets=[member.linkname for member in links]):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    archive = root / "bundle.tar.gz"
                    destination = root / "installed"
                    destination.mkdir()
                    with tarfile.open(archive, "w:gz") as bundle:
                        for member in links:
                            bundle.addfile(member)
                    with self.assertRaises(HostInstallError) as raised:
                        host_install._extract_tar(
                            archive, "bundle", destination, mode="r:gz"
                        )
                    self.assertEqual(
                        raised.exception.code, "host-install.archive-link-invalid"
                    )

    def test_member_paths_remain_strict_even_when_the_result_would_be_inside(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "bundle.tar.gz"
            destination = root / "installed"
            destination.mkdir()
            with tarfile.open(archive, "w:gz") as bundle:
                _file(bundle, "bundle/lib/../main", b"not admitted")
            with self.assertRaises(HostInstallError) as raised:
                host_install._extract_tar(archive, "bundle", destination, mode="r:gz")
            self.assertEqual(raised.exception.code, "host-install.archive-traversal")

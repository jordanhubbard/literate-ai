"""Contained tar links retain their executable location without gaining traversal."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath

from literate_ai.adapters import host_install
from literate_ai.adapters.host_install import HostInstallError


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


class HostInstallArchiveLinkTests(unittest.TestCase):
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

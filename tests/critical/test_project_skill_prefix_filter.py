"""Skill-root prefix filtering must work on every supported Python version.

The filter once used ``PurePath.parser`` (3.13+) and ``with_segments`` (3.12+),
so every Python 3.11/3.12 validation raised AttributeError. The supported-version
CI cells execute this module on those interpreters.
"""

from __future__ import annotations

import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath

from literate_ai.projects import _is_relative_to


class SkillPrefixFilterTests(unittest.TestCase):
    def test_matches_pathlib_for_posix_and_windows_paths(self):
        cases = (
            (PurePosixPath("/p/skills/a/SKILL.md"), PurePosixPath("/p/skills")),
            (PurePosixPath("/p/skillsx/SKILL.md"), PurePosixPath("/p/skills")),
            (PurePosixPath("/p/Skills/SKILL.md"), PurePosixPath("/p/skills")),
            (PurePosixPath("/p"), PurePosixPath("/p/skills")),
            (PurePosixPath("/p/skills"), PurePosixPath("/")),
            (PurePosixPath("rel/a"), PurePosixPath(".")),
            (PureWindowsPath("C:/P/Skills/a/SKILL.md"), PureWindowsPath("c:/p/skills")),
            (PureWindowsPath("C:/P/other/SKILL.md"), PureWindowsPath("c:/p/skills")),
            (Path(__file__), Path(__file__).parent),
            (Path(__file__).parent, Path(__file__)),
        )
        for path, prefix in cases:
            with self.subTest(path=str(path), prefix=str(prefix)):
                self.assertEqual(
                    _is_relative_to(path, prefix), path.is_relative_to(prefix)
                )


if __name__ == "__main__":
    unittest.main()

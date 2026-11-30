"""Typed Windows layout path preflight (PROJECT-LAYOUT-001 S4).

Name, alias, component-limit and modeled absolute-length rules are pure and run
on every host. The Windows-only class is probe/model evidence: it queries the
native long-path state and volume component limit and checks the preflight
against the real root length. It creates no over-limit path; actual native
behaviour is left to the final native owner apply/compensate/recover cells.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_windows_paths as paths
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

ROOT = "C:\\Users\\builder\\project"


def _codes(rows):
    return [(row["path"], row["code"]) for row in rows]


class WindowsLayoutPathModelTests(unittest.TestCase):
    def blockers(self, coordinates, **options):
        options.setdefault("windows", True)
        options.setdefault("long_paths", False)
        options.setdefault("component_limit", 255)
        return paths.windows_layout_path_blockers(ROOT, coordinates, **options)

    def test_reserved_device_names_are_typed_on_every_host(self):
        for name in ("CON", "nul.txt", "com1.json", "LPT9", "aux .md", "COM¹"):
            with self.subTest(name=name):
                rows = self.blockers([f"litai/docs/{name}"], windows=False)
                self.assertEqual(
                    _codes(rows), [(f"litai/docs/{name}", paths.WINDOWS_PATH_CODE)]
                )
                self.assertIn("reserved", rows[0]["reason"])

    def test_trailing_dot_space_and_reserved_characters_are_typed(self):
        for coordinate in (
            "litai/docs/notes.",
            "litai/docs /x",
            "litai/a:b",
            "litai/a|b",
            "litai/a?b",
            'litai/a"b',
        ):
            with self.subTest(coordinate=coordinate):
                rows = self.blockers([coordinate], windows=False)
                self.assertEqual(
                    _codes(rows), [(coordinate, paths.WINDOWS_PATH_CODE)]
                )

    def test_case_and_normalization_aliases_are_typed(self):
        rows = self.blockers(["litai/Docs/a.md", "litai/docs/A.md"], windows=False)
        self.assertEqual(_codes(rows), [("litai/docs/A.md", paths.WINDOWS_PATH_CODE)])
        self.assertIn("alias of litai/Docs/a.md", rows[0]["reason"])

    def test_portable_names_pass_and_posix_hosts_skip_absolute_length(self):
        long = "litai/" + "/".join(["d" * 60] * 6) + "/component.md"
        self.assertEqual(self.blockers(["litai/SKILL.md", long], windows=False), [])

    def test_file_limit_counts_full_absolute_windows_path_and_nul(self):
        prefix = len(ROOT) + 1  # separator
        allowed = "litai/" + "x" * (paths.MAX_PATH - 1 - prefix - len("litai/"))
        refused = allowed + "y"
        self.assertEqual(len(ROOT) + 1 + len(allowed), paths.MAX_PATH - 1)
        self.assertEqual(self.blockers([allowed]), [])
        rows = self.blockers([refused])
        self.assertEqual(_codes(rows), [(refused, paths.WINDOWS_PATH_CODE)])
        self.assertIn("260 characters", rows[0]["reason"])

    def test_directory_limit_is_create_directory_limit(self):
        prefix = len(ROOT) + 1
        name = "litai/" + "d" * (paths.MAX_DIRECTORY_PATH - 1 - prefix - len("litai/"))
        self.assertEqual(self.blockers([name], directories=[name]), [])
        longer = name + "d"
        self.assertEqual(self.blockers([longer]), [])  # a file may be longer
        self.assertEqual(
            _codes(self.blockers([], directories=[longer])),
            [(longer, paths.WINDOWS_PATH_CODE)],
        )

    def test_utf16_code_units_not_code_points(self):
        prefix = len(ROOT) + 1 + len("litai/")
        # U+1F600 is one code point but two UTF-16 code units.
        coordinate = "litai/" + "\U0001f600" * -(-(paths.MAX_PATH - prefix) // 2)
        self.assertEqual(_codes(self.blockers([coordinate]))[0][0], coordinate)

    def test_long_path_awareness_removes_only_the_overall_length_rule(self):
        nested = "litai/" + "/".join(["x" * 200] * 3)
        self.assertEqual(_codes(self.blockers([nested]))[0][0], nested)
        self.assertEqual(self.blockers([nested], long_paths=True), [])
        self.assertEqual(
            _codes(self.blockers(["litai/CON"], long_paths=True)),
            [("litai/CON", paths.WINDOWS_PATH_CODE)],
        )

    def test_component_limit_applies_with_and_without_long_paths(self):
        oversized = "litai/" + "x" * 300
        for aware in (False, True):
            with self.subTest(long_paths=aware):
                rows = self.blockers([oversized], long_paths=aware)
                self.assertEqual(_codes(rows), [(oversized, paths.WINDOWS_PATH_CODE)])
                self.assertIn("volume limit 255", rows[0]["reason"])
        # The limit is the queried value, never an assumed constant.
        self.assertEqual(
            self.blockers(["litai/" + "x" * 100], component_limit=128), []
        )
        self.assertEqual(
            len(self.blockers(["litai/" + "x" * 129], component_limit=128)), 1
        )

    def test_component_limit_is_not_queried_off_windows(self):
        with patch.object(paths, "windows_maximum_component_length") as query:
            paths.windows_layout_path_blockers("/srv/p", ["litai/x"], windows=False)
        query.assert_not_called()

    def test_long_path_default_is_conservative_off_windows(self):
        with patch.object(paths.os, "name", "posix"):
            self.assertFalse(paths.windows_long_paths_enabled())

    def test_require_raises_typed_plan_error_for_first_blocker(self):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            paths.require_windows_layout_paths(
                ROOT,
                ["litai/ok.md", "litai/PRN", "litai/nul"],
                windows=True,
                long_paths=False,
                component_limit=255,
            )
        self.assertEqual(raised.exception.code, paths.WINDOWS_PATH_CODE)
        self.assertIn("litai/PRN", raised.exception.message)
        paths.require_windows_layout_paths(
            ROOT, ["litai/ok.md"], windows=True, long_paths=False, component_limit=255
        )

    def test_non_canonical_coordinates_are_refused(self):
        for coordinate in ("", "/abs", "a//b", "a/../b", "a\\b"):
            with self.subTest(coordinate=coordinate):
                self.assertEqual(len(self.blockers([coordinate], windows=False)), 1)


@unittest.skipUnless(
    os.name == "nt",
    "native Windows long-path and volume component probes; POSIX runs the model only",
)
class WindowsLayoutPathNativeTests(unittest.TestCase):
    def test_native_probe_and_real_root_length(self):
        aware = paths.windows_long_paths_enabled()
        self.assertIsInstance(aware, bool)
        with tempfile.TemporaryDirectory() as temporary:
            limit = paths.windows_maximum_component_length(Path(temporary))
            self.assertGreater(limit, 0)
            rows = paths.windows_layout_path_blockers(
                Path(temporary), ["litai/" + "x" * (limit + 1)]
            )
            self.assertEqual(len(rows), 1)
            self.assertIn("volume limit", rows[0]["reason"])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            room = paths.MAX_PATH - 2 - len(str(root)) - len("litai\\")
            refused = "litai/" + "x" * (room + 1)
            rows = paths.windows_layout_path_blockers(
                root, [refused], long_paths=False
            )
            self.assertEqual(_codes(rows), [(refused, paths.WINDOWS_PATH_CODE)])
            self.assertEqual(
                paths.windows_layout_path_blockers(
                    root, ["litai/" + "x" * room], long_paths=False
                ),
                [],
            )


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import importlib.util
import re
import sys
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "docs" / "courses" / "release-1.4"
SPEC = importlib.util.spec_from_file_location(
    "release_film_1_4_compile", SOURCE / "compile_story.py"
)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE
_DONT_WRITE_BYTECODE = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    SPEC.loader.exec_module(MODULE)
finally:
    sys.dont_write_bytecode = _DONT_WRITE_BYTECODE


class ReleaseFilmCompileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.narrative = (SOURCE / "NARRATIVE.md").read_text(encoding="utf-8")
        cls.story = MODULE.compile_narrative(cls.narrative)

    def test_script_has_six_bounded_chapters(self) -> None:
        self.assertEqual([c["id"] for c in self.story["chapters"]], sorted(MODULE.SHOT))
        self.assertTrue(
            all(c["animatic_seconds"] <= 180 for c in self.story["chapters"])
        )
        self.assertEqual(self.story["release"], "1.4.0")

    def test_turns_keep_the_approved_cast_and_full_direction(self) -> None:
        for turn in self.story["turns"]:
            self.assertEqual(turn["voice"], MODULE.BASE.VOICE[turn["speaker"]])
            self.assertTrue(all(turn["performance"].values()))
            self.assertNotIn("*Play:*", turn["text"])

    def test_every_chapter_cites_the_claim_ledger(self) -> None:
        ledger = (SOURCE / "RESEARCH.md").read_text(encoding="utf-8")
        cited = set(re.findall(r"\bR[0-9]+\b", self.narrative))
        defined = set(re.findall(r"^- \*\*(R[0-9]+)\*\*", ledger, re.MULTILINE))
        self.assertTrue(cited)
        self.assertLessEqual(cited, defined)
        for chapter in re.split(r"^## ", self.narrative, flags=re.MULTILINE)[1:]:
            self.assertRegex(chapter, r"\*\*Evidence:\*\* \[R[0-9]+")

    def test_refuses_a_missing_chapter(self) -> None:
        with self.assertRaises(ValueError):
            MODULE.compile_narrative(self.narrative.split("## 06 —")[0])


if __name__ == "__main__":
    unittest.main()

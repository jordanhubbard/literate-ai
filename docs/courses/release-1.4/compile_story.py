"""Compile the 1.4 narrative into bounded chapter speech manifests.

Reuses the reviewed 1.3.1 turn and annotation grammar without changing that
historical source. Only the chapter set, shots and film identity differ.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import math
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
_PATH = HERE.parent / "full-onboarding" / "compile_story.py"
_SPEC = importlib.util.spec_from_file_location("full_onboarding_grammar", _PATH)
assert _SPEC and _SPEC.loader
BASE = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = BASE
_DONT_WRITE_BYTECODE = sys.dont_write_bytecode
try:
    sys.dont_write_bytecode = True
    _SPEC.loader.exec_module(BASE)
finally:
    sys.dont_write_bytecode = _DONT_WRITE_BYTECODE

VOICE = dict(BASE.VOICE)
SHOT = {
    "01": "scope",
    "02": "install",
    "03": "adopt",
    "04": "measured",
    "05": "gates",
    "06": "upgrade",
}
FILM_ID = "shorter-loops-same-gates"
TITLE = "Shorter Loops, Same Gates"
SCENE_SECONDS = 180


def compile_narrative(source: str) -> dict[str, object]:
    chapters = BASE._chapters(source)
    if [item.identifier for item in chapters] != sorted(SHOT):
        raise ValueError("narrative must contain chapters 01 through 06 exactly once")
    result: list[dict[str, object]] = []
    all_turns: list[dict[str, object]] = []
    for chapter in chapters:
        body = source[chapter.start : chapter.end]
        turns: list[dict[str, object]] = []
        for match in BASE.TURN.finditer(body):
            if not match.group("id").startswith(chapter.identifier + "."):
                raise ValueError("turn identifier does not match its chapter")
            annotation = BASE.ANNOTATION.fullmatch(match.group("direction").strip())
            if annotation is None:
                raise ValueError(
                    f"turn {match.group('id')} lacks complete performance direction"
                )
            text = BASE._plain(match.group("text"))
            words = len(re.findall(r"[A-Za-z0-9]+(?:[-'’.][A-Za-z0-9]+)*", text))
            # Animatic estimate only; measured recordings replace it.
            seconds = round(min(30.0, max(2.5, words / 2.65 + 1.0)), 3)
            speaker = "sam" if match.group("speaker") == "Sam" else "litai"
            turn = {
                "id": match.group("id").replace(".", "-"),
                "chapter": chapter.identifier,
                "speaker": speaker,
                "voice": VOICE[speaker],
                "text": text,
                "seconds": seconds,
                "shot": SHOT[chapter.identifier],
                "performance": {
                    "play": BASE._plain(annotation.group("play")),
                    "listen": BASE._plain(annotation.group("listen")),
                    "focus": BASE._plain(annotation.group("focus")),
                },
            }
            turns.append(turn)
            all_turns.append(turn)
        if not turns:
            raise ValueError(f"chapter {chapter.identifier} has no dialogue")
        duration = sum(float(item["seconds"]) + 0.15 for item in turns)
        if not math.isfinite(duration) or duration > SCENE_SECONDS:
            raise ValueError(f"chapter {chapter.identifier} exceeds the scene budget")
        result.append(
            {
                "id": chapter.identifier,
                "title": chapter.title,
                "shot": SHOT[chapter.identifier],
                "turns": turns,
                "animatic_seconds": round(duration, 3),
            }
        )
    identifiers = [str(item["id"]) for item in all_turns]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError("turn identifiers must be unique")
    return {
        "schema": "literate-ai/full-onboarding-story@1",
        "id": FILM_ID,
        "title": TITLE,
        "release": "1.4.0",
        "speakers": {"sam": "Sam", "litai": "Literate AI"},
        "voices": VOICE,
        "chapters": result,
        "turns": all_turns,
        "boundary": (
            "Authored timing is animatic-only; release rendering requires measured "
            "approved-cast recordings and complete playback approval."
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--narrative", type=Path, default=Path(__file__).with_name("NARRATIVE.md")
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output exists; preserve prior production inputs")
    document = compile_narrative(args.narrative.read_text(encoding="utf-8"))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "chapters": len(document["chapters"]),
                "turns": len(document["turns"]),
                "output": str(args.output),
            }
        )
    )


if __name__ == "__main__":
    main()

"""Make a local espeak-ng scratch track for timing and visual review.

A scratch track is never a release recording. It replaces the approved Magpie
voices with local system speech, renames the film as a scratch cut, and writes
receipts that name espeak-ng as the provider. The release film must be recorded
with the approved cast through ../full-onboarding/synthesize.py.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
import wave
from pathlib import Path

SCRATCH_VOICE = {"sam": "en-us", "litai": "en-us+f3"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--story", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--words-per-minute", type=int, default=165)
    args = parser.parse_args()
    engine = shutil.which("espeak-ng")
    if engine is None:
        parser.error("espeak-ng is not installed; nothing was written")
    if args.output.exists():
        parser.error("output exists; preserve prior scratch custody")
    story = json.loads(args.story.read_bytes())
    story["id"] += "-scratch"
    story["title"] += " (scratch track, not for release)"
    story["voices"] = SCRATCH_VOICE
    story["scratch"] = {
        "provider": "espeak-ng",
        "release_story_sha256": digest(args.story.read_bytes()),
        "boundary": "Local system speech for timing and visual review only.",
    }
    for turn in story["turns"]:
        turn["voice"] = SCRATCH_VOICE[turn["speaker"]]
    for chapter in story["chapters"]:
        for turn in chapter["turns"]:
            turn["voice"] = SCRATCH_VOICE[turn["speaker"]]
    story_bytes = (json.dumps(story, indent=2) + "\n").encode()
    voices = args.output / "voices"
    voices.mkdir(parents=True)
    (args.output / "story.json").write_bytes(story_bytes)
    version = subprocess.run(
        [engine, "--version"], check=True, capture_output=True, text=True
    ).stdout.strip()
    with tempfile.TemporaryDirectory() as scratch:
        for turn in story["turns"]:
            target = Path(scratch) / f"{turn['id']}.wav"
            subprocess.run(
                [
                    engine,
                    "-v",
                    turn["voice"],
                    "-s",
                    str(args.words_per_minute),
                    "-w",
                    str(target),
                    turn["text"],
                ],
                check=True,
                timeout=60,
            )
            audio = target.read_bytes()
            with wave.open(str(target)) as source:
                rate, frames = source.getframerate(), source.getnframes()
            (voices / target.name).write_bytes(audio)
            receipt = {
                "provider": "espeak-ng",
                "engine_version": version,
                "voice": turn["voice"],
                "story_sha256": digest(story_bytes),
                "turn_id": turn["id"],
                "speaker": turn["speaker"],
                "text_sha256": digest(turn["text"].encode()),
                "audio_sha256": digest(audio),
                "sample_rate": rate,
                "frames": frames,
                "seconds": frames / rate,
                "review": "scratch track; not a release recording",
            }
            (voices / f"{turn['id']}.voice.json").write_text(
                json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
            )
    print(json.dumps({"turns": len(story["turns"]), "output": str(args.output)}))


if __name__ == "__main__":
    main()

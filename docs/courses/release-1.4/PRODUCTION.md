# Production plan — Shorter Loops, Same Gates

**State:** script, claim ledger, compiler, player and scratch path authored. The
release recording with the approved cast, the release render and the human
listening, viewing, factual and accessibility approval are all pending. No 1.4 film
is published. The local espeak-ng scratch cut predates the 2026-11-29 correction that
removed every timing figure (turns 01.02, 04.02–04.06 and 05.01, and the chapter 04
panel) and the four turns added for the refreshed highlights (04.09, 04.10, 05.05
and 05.06), and is stale; rebuild it before any timing or layout review.

## Cast and voices

The film keeps the cast and voices already approved for the 1.3.1 film:

- Sam: `Magpie-Multilingual.EN-US.Jason.Neutral`.
- LitAI: `Magpie-Multilingual.EN-US.Aria`.

As the [1.3.1 production plan](../full-onboarding/PRODUCTION.md) records, cast
approval does not approve new utterances. Every new turn must be listened to at
normal speed. Do not silently fall back to system speech. The espeak-ng scratch
track below exists only to check timing, captions and layout before recording.

## Claims

Every factual line cites the [claim ledger](RESEARCH.md). Commands appear as panel
labels and are illustrations, not terminal recordings. The film quotes no timing:
any future figure must come from a fresh qualified measurement bound to the source
that ran, never from a commit message. Deferred 1.5.0
work is named as deferred. If the 1.4.0 highlights change when they are reconciled
with the release goal manifest, update the narrative and re-record only the
affected turns. Turn 06.02 changed on 2026-11-30, when PROJECT-LAYOUT-001 returned
to 1.4.0: it no longer says that existing projects keep their recorded paths. Once
`litai update` migration lands and qualifies, it may name the move into `litai/`
explicitly; record it after that decision.

## Build

Generated speech and media stay in ignored build custody outside Git.

```sh
REL=docs/courses/release-1.4
FULL=docs/courses/full-onboarding
PILOT=docs/courses/animated-onboarding
OBJ_DIR=_build/av/release-1.4
TOOLCHAIN=_build/av/toolchain

python3 "$REL/compile_story.py" --output "$OBJ_DIR/story.json"

# Release recording (approved cast; needs an NVIDIA Build API key):
python3 "$PILOT/speech.py" voices --api-key-file /private/path/to/nvidia-key \
  --output "$OBJ_DIR/voice-catalog.json"
python3 "$FULL/synthesize.py" --story "$OBJ_DIR/story.json" \
  --catalog "$OBJ_DIR/voice-catalog.json" --output "$OBJ_DIR/voices" \
  --api-key-file /private/path/to/nvidia-key --minimum-request-interval-seconds 7
python3 "$FULL/prepare.py" --story "$OBJ_DIR/story.json" \
  --audio-dir "$OBJ_DIR/voices" --output "$OBJ_DIR/package"

# Or, for a local scratch cut only:
#   python3 "$REL/scratch.py" --story "$OBJ_DIR/story.json" --output "$OBJ_DIR/scratch"
#   python3 "$FULL/prepare.py" --story "$OBJ_DIR/scratch/story.json" \
#     --audio-dir "$OBJ_DIR/scratch/voices" --output "$OBJ_DIR/package"

mkdir -p "$TOOLCHAIN"
cp "$PILOT/package.json" "$PILOT/package-lock.json" "$TOOLCHAIN/"
npm ci --prefix "$TOOLCHAIN" --ignore-scripts
node "$REL/build.mjs" "$OBJ_DIR/package" "$TOOLCHAIN"
node "$FULL/capture.mjs" "$OBJ_DIR/package" "$TOOLCHAIN" /path/to/chrome
printf '{"review":"pending"}\n' > "$OBJ_DIR/package/review.json"
litai video plan "$OBJ_DIR/package/course.json"
litai video build "$OBJ_DIR/package/course.json" \
  --output "$OBJ_DIR/final" --font /path/to/font.ttf --narration recorded
litai video verify /path/to/video-result.json --manifest "$OBJ_DIR/package/course.json"
```

The compiler, synthesizer, preparer and capture are the 1.3.1 pipeline's own
scripts; this package adds only its narrative, chapter set, panels and scratch path.

## Review and delivery gates

- Listen to every recorded turn and the assembled film at normal speed.
- Watch the complete moving cut with sound, then inspect staging muted and in the
  static/reduced-motion mode.
- Record voice, visual, factual and accessibility outcomes separately against the
  exact media hashes, as the [1.3.1 approval](../../../verification/onboarding-1.3.1-approval.json) did.
- Only then link the film from the courses index, getting-started guide and README,
  and publish it to an authorized destination. Rendering grants no publication.

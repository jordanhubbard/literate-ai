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

The release-specific compiler and browser builder reuse the 1.3.1 grammar,
synthesizer, preparer and capture scripts; this package adds only its narrative, chapter set, panels and scratch path.

## Review and delivery gates

- Listen to every recorded turn and the assembled film at normal speed.
- Watch the complete moving cut with sound, then inspect staging muted and in the
  static/reduced-motion mode.
- Record voice, visual, factual and accessibility outcomes separately against the
  exact media hashes, as the [1.3.1 approval](../../../verification/onboarding-1.3.1-approval.json) did.
- Only then link the film from the courses index, getting-started guide and README,
  and publish it to an authorized destination. Rendering grants no publication.

## Supported score and correction boundary

The current 46-turn score uses settled, purposeful poses and factual diagrams,
with each complete retained utterance as a cue. `prepare.py` validates story,
text, voice and audio provenance and measures that utterance’s start/end from its
WAV. The renderer selects the authored pose and emphasis at that measured cue; the
rig settles continuously at a bounded spatial speed and then holds. It does not
infer phrase positions, restart unchanged reaches or add idle reactions.
Listening direction is an explicit attention target in the turn score. Static
and reduced-motion modes keep the same labels, diagram and focal emphasis.

The source correction addresses the seven factual findings and six renderer
findings on base `28f9c0a8c7b23e65e2381c7b6f29155600185258`, including Git LFS,
native release authority, source-intake review, the scoped custodian runner
contract, UPDATE versus REBIND, contained repository placement and explicit
turn/card mapping. Source correctness is not acting or media acceptance.

Before a release render, recompile all 46 turns, obtain provenance-matching
approved-cast recordings for the corrected dialogue, and retain their actual
measured boundaries. Review every turn at playback size for title/card/caption
fit, the PLAN/APPLY and UPDATE/REBIND distinctions, scope labels and repository
placement. Listen and view the complete moving cut, inspect it muted, compare
the static fallback, and record voice, motion, factual and accessibility outcomes
separately against the final media hashes. The historical 42-turn espeak cut
remains stale history; no recording, render or human approval is supplied by this
source patch. Finer phrase staging requires measured alignment and a separately
reviewed score; it cannot be fabricated from an animatic estimate.

Pose changes start at measured utterance cues and use a bounded rig travel speed
to settle continuously. Unchanged targets keep their pose; they do not restart
a reach on each line. This is authored rig motion, not inferred phrase alignment.
The existing capture check for continuous hand positions remains unchanged.

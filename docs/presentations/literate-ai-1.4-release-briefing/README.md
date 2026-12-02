# Literate AI 1.4 release briefing

The [editable PowerPoint deck](literate-ai-1.4-release-briefing.pptx) introduces
Literate AI 1.4.0 in 12 slides with speaker notes:

- the 1.4.0 priority, pull-request cycle time, and the repeated work that shared
  validation and locked-authority observations remove (no timing is claimed;
  measured improvements will come from fresh qualified measurements);
- why that reuse does not weaken any check;
- CI timing and de-duplicated qualification;
- native adoption corrections and the explicit Cursor handoff;
- library, language, Windows and worker qualification;
- upgrading from 1.3.1;
- the work deferred to 1.5.0 with recorded user approval;
- a readiness snapshot at the reviewed release candidate `cb9073b2c`.

The deck is a status artifact, not release evidence. The
[release-goal manifest](../../roadmap/release-goals.json), the
[active roadmap](../../roadmap/active-work.md), exact-commit CI and release receipts
remain the authority.

The tracked deck and its [validation](validation.json) stay the dated snapshot at
`cb9073b2c`; they are history and are not edited after the release commit. The final
readiness rendering is made against the release commit with explicit inputs and
produces publication artifacts only (the deck and a manifest with the candidate, the
readiness input and the builder hash), written outside the repository:

```sh
_build/doc-toolchain/bin/python docs/presentations/literate-ai-1.4-release-briefing/build_deck.py \
  --candidate <release commit> --readiness <readiness.json> \
  --output <private path>/literate-ai-1.4-release-briefing.pptx \
  --report <private path>/manifest.json
```

The explicit rendering also applies the builder's `CURRENT_CLAIMS`: the current
deferral count (28, after PROJECT-LAYOUT-001 returned to 1.4.0 on 2026-11-30), the
deferred-work list without containment, and the `litai update` upgrade path. The
tracked snapshot keeps its dated text. The builder refuses an explicit rendering
whose output or report lies inside the repository. The readiness JSON is computed at that commit from the release-goal
manifest and the active roadmap; its shape is documented in
[`build_deck.py`](build_deck.py). The rendered review of the final artifact is
recorded with the publication, not in this directory.

## Rebuild the tracked snapshot

Without `--candidate`/`--readiness` the builder reproduces the tracked snapshot's
slide text and notes.

```sh
make doc-toolchain-bootstrap
_build/doc-toolchain/bin/python docs/presentations/literate-ai-1.4-release-briefing/build_deck.py \
  --output docs/presentations/literate-ai-1.4-release-briefing/literate-ai-1.4-release-briefing.pptx \
  --report _build/literate-ai-1.4-release-briefing/structure.json
```

All slide text and notes live in [`build_deck.py`](build_deck.py). The
[deck specification](deck-specification.md) records its audience, sequence and
authority boundary.

## Exact artifact

- Slides: 12, editable widescreen PowerPoint, 12 notes pages
- Validation: [structure and rendered-review record](validation.json)

The validation checks slide geometry, speaker notes on every slide, font use and
placeholder text. All 12 pages were rendered through LibreOffice and inspected for
clipping, overlap and readability. LibreOffice substitutes a font for Aptos, so
native PowerPoint rendering is not claimed. `python-pptx` embeds ZIP timestamps,
so a rebuild reproduces the slide content but not necessarily the file's SHA-256.

The [1.3.1 release briefing](../literate-ai-1.3.1-release-briefing/README.md) is the
previous release's history.

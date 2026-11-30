# Literate AI 1.4 release briefing specification

## Audience and purpose

Give users, contributors and stakeholders one short account of what Literate AI
1.4.0 changes, why pull-request cycle time came first, how to upgrade from 1.3.1,
what moves to 1.5.0 and how ready the release candidate is.

## Visual direction

- Editorial technical briefing in navy, cream, orange and teal, matching the 1.3.1
  briefing so the two read as a series.
- Widescreen 16:9 canvas with Aptos text and Consolas for commands.
- No decorative imagery. Every slide carries speaker notes that name its sources.

## Slide sequence

1. Cover: Literate AI 1.4.0, less repeated work and dependable adoption.
2. Summary: the five things 1.4.0 delivers or defers.
3. Refresher: what Literate AI is.
4. Priority: why pull-request time came first.
5. Source: where the repeated work was removed, before and in 1.4.0. No timing
   is claimed until fresh qualified measurements exist.
6. Safety: how observation reuse refuses stale state.
7. CI: explicit timing, de-duplicated qualification and the CI profile draft.
8. Adoption: the native adoption flow and its 1.4 corrections.
9. Qualification: libraries, sources, Windows and workers.
10. Upgrade: install commands and Standard rebind.
11. Deferred to 1.5.0 with approval.
12. Readiness snapshot at the reviewed candidate.

## Authority boundary

Claims come from `CHANGELOG.md` (1.4.0 highlights), the named source changes (not
commit messages), the release-goal manifest `docs/roadmap/release-goals.json`, the
roadmap `docs/roadmap/active-work.md` and the approved deferral records. The deck
quotes no timing: earlier figures were not bound to the source that ran. Measured
improvements will be reported from fresh qualified measurements. The deck is a status
artifact, not release evidence.

## Final rendering

The tracked deck and `validation.json` are the dated snapshot at `cb9073b2c` and
remain unchanged history. The final readiness rendering passes the release commit
and a readiness input computed at that commit explicitly; it produces publication
artifacts only (deck and manifest), outside the repository, so no tracked file is
edited after the release commit. All 12 slides, the speaker notes and a rendered
review of the final artifact remain required.

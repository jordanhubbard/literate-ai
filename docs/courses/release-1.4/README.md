# Shorter Loops, Same Gates (1.4 film, in production)

The 1.4.0 introductory film. Sam and LitAI cover what 1.4.0 changes: installation
and `litai doctor`, read-only adoption plans, the repeated work 1.4.0 removes from
pull-request cycles (no timing is claimed), the checks that still always run, the review and
release gates that still apply, including who holds release-runner credentials, the
work deferred to 1.5.0 and the upgrade path from 1.3.1.

**Status:** not yet a release artifact. The [script and animation score](NARRATIVE.md),
[claim ledger](RESEARCH.md), chapter compiler, panels and scratch path are authored.
Recording with the approved cast, the release render and human listening, viewing,
factual and accessibility approval are pending; see the
[production plan](PRODUCTION.md). Until then, the
[1.3.1 film](../full-onboarding/README.md) remains labelled history and the
[getting-started guide](../../user/getting-started.md) is the 1.4 introduction.

The package reuses the 1.3.1 pipeline's compiler grammar, synthesizer, preparer and
fixed-time capture unchanged. It adds its own six chapters, 46 turns and panels through the
[story compiler](compile_story.py), [offline player](player.mjs),
[stage template](stage.html) and [browser build](build.mjs). The
[scratch-track maker](scratch.py) produces a local espeak-ng cut for timing and
layout review only.
The [compiler test](../../../tests/critical/test_release_film_1_4_compile.py) checks the
structure, cast and claim citations.

The current score and player use explicit turn IDs for factual panels, repository
placement, emphasis and settled speaker/listener poses. Cues use the complete
utterance’s measured recording boundaries; no finer phrase timing is inferred.
Static mode retains the explanation. These source corrections do not approve
new audio, acting or a release render. The old 42-turn scratch cut remains
historical and cannot verify the current 46-turn script.

Pose changes start at measured utterance cues and use a bounded rig travel speed
to settle continuously. Unchanged targets keep their pose; they do not restart
a reach on each line. This is authored rig motion, not inferred phrase alignment.
The existing capture check for continuous hand positions remains unchanged.

For source inspection without recordings, the player accepts an untimed chapter
fixture and exposes `window.presentation.inspectTurn(id)`. Such a preview disables
playback and timeline seeking, labels itself untimed, and cannot provide a media
receipt or measured cue approval. Timed rendering still requires prepared recording
boundaries. The intrinsic 1280×720 stage scales to narrow viewports; the transcript
and keyboard controls remain available outside it.

# Shorter Loops, Same Gates

The 1.4.0 introductory Sam / LitAI script and animation score. **Script for review.**
It is not yet voiced with the approved cast, rendered, or approved. The cast, voices
and animation treatment are those already approved for the
[1.3.1 film](../full-onboarding/README.md). That approval does not cover these new
lines. Every factual line cites a claim in [RESEARCH.md](RESEARCH.md); production
requirements are in [PRODUCTION.md](PRODUCTION.md).

Audience: engineers who saw an earlier Literate AI release, or none, and want to
know what 1.4.0 changes before installing it. Sam stays skeptical and practical.
LitAI answers with source facts and their limits rather than adjectives, and quotes
no timing that is not bound to the source that ran.

**Performance notation.** Each numbered turn gives the exact speech, a held
speaker pose, the listener’s attention and one audience focus. Each cue anchors the
complete retained utterance: its start and end come from the prepared recording’s
measured WAV duration. The diagram and selected labels hold for that turn. The rig moves continuously
into each authored pose at a bounded travel speed, then holds; travel duration
comes from rig geometry, not a guessed spoken phrase.
The current pipeline supplies no alignment within an utterance, so this score
requires no guessed phrase times or repeated reach cycle. Finer phrase staging
requires measured cues and a separately reviewed score. No idle drift or canned
laughter. Commands appear on screen as labels; the soundtrack never reads flags
aloud. Settled poses and static mode retain the same explanation.

**Visual spine.** The shared workbench and the existing-source folder from the
1.3.1 film, a single coffee mug as a callback, and one panel per chapter. Panels
show commands and source facts with their scope labels. They are illustrations,
not terminal recordings.

## 01 — Same gates, shorter loops

**Teaching job:** Say what 1.4.0 is about and separate it from the 1.3.1 film.
**Evidence:** [R1, R2](RESEARCH.md#release-scope).

**01.01 · Sam:** “Last time you cost me eight hours of coffee breaks. What does version one point four take away from me now?”

*Play:* Sam holds a questioning pose and looks toward the coffee mug. *Listen:* LitAI watches Sam with both hands at rest.
*Focus/hold:* Coffee mug; the checks card stays in view.

**01.02 · LitAI:** “Mostly repeated work. One point four concentrates on two things: shorter pull-request cycles, and existing-repository adoption you can depend on.”

*Play:* LitAI indicates the two release-focus cards and holds the pose. *Listen:* Sam reads the two highlighted cards.
*Focus/hold:* PULL REQUESTS and ADOPTION, together.

**01.03 · Sam:** “Shorter cycles usually means somebody quietly deleted the tests.”

*Play:* Sam holds a skeptical expression beside the checks card. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* CHECKS STILL RUN.

**01.04 · LitAI:** “Not here. The checks still run. The framework stopped recomputing the same answers inside them, and it observes every reused value again before a validation pass can close.”

*Play:* LitAI indicates the checks card and holds. *Listen:* Sam reads it with a settled expression.
*Focus/hold:* CHECKS STILL RUN; the scope label explains fresh reobservation.

**01.05 · Sam:** “And the film with the coffee?”

*Play:* Sam looks toward the mug with his hands at rest. *Listen:* LitAI watches him.
*Focus/hold:* Coffee mug and the history label.

**01.06 · LitAI:** “It stays, labelled as one point three point one history. This film describes one point four. Different release, different film.”

*Play:* LitAI holds a settled pose beside the history card. *Listen:* Sam reads the release label.
*Focus/hold:* The earlier film is labelled 1.3.1 history.

## 02 — Install the release, then ask the host

**Teaching job:** Show acquisition, prerequisites and the first command.
**Evidence:** [R3, R4](RESEARCH.md#installation-and-host).

**02.01 · Sam:** “Fine. Where do I start? Clone the repository and hope?”

*Play:* Sam holds a questioning pose toward the acquisition card. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* Published wheel card.

**02.02 · LitAI:** “Start with the published wheel. Python three point eleven or newer, Git, Git LFS, and a fresh virtual environment. Install that exact wheel.”

*Play:* LitAI indicates the host-baseline and exact-wheel cards. *Listen:* Sam reads the requirement rows.
*Focus/hold:* Python 3.11+, Git and Git LFS; then the exact wheel.

**02.03 · Sam:** “And then I find out what's missing by reading a stack trace.”

*Play:* Sam holds a skeptical expression beside the doctor card. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* litai doctor.

**02.04 · LitAI:** “Then you run doctor. It reports the host, its native tools and the selected coding assistant’s sign-in state before any project is involved.”

*Play:* LitAI indicates the doctor card and holds. *Listen:* Sam reads the host-status scope label.
*Focus/hold:* Host and selected coding-assistant state, before a project.

**02.05 · Sam:** “Do I need a coding assistant just to adopt a repository?”

*Play:* Sam looks at the native-adoption requirement row. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* Native adoption baseline.

**02.06 · LitAI:** “Minimal native adoption needs Python, Git and Git LFS. Model-backed generation also needs an authenticated coding assistant: Codex, Claude, Cursor Agent or OpenCode.”

*Play:* LitAI indicates the two distinct requirement rows. *Listen:* Sam reads both rows with a settled expression.
*Focus/hold:* Adoption: Python, Git and Git LFS; generation adds authentication.

## 03 — Adopt without moving in

**Teaching job:** Show the read-only adoption plan, the acknowledged apply and what
it writes.
**Evidence:** [R5, R6, R7](RESEARCH.md#adoption).

**03.01 · Sam:** “My repository already has a build, a test suite, and a CI system I paid for in tears.”

*Play:* Sam looks toward the application-source folder inside the repository. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* Existing repository and native source.

**03.02 · LitAI:** “Keep them. Onboard adopt first shows you a read-only plan. Nothing changes until you apply that exact plan with an acknowledgement.”

*Play:* LitAI indicates PLAN and holds; APPLY is visible but unselected. *Listen:* Sam reads the read-only plan label.
*Focus/hold:* PLAN before acknowledged APPLY.

**03.03 · Sam:** “And then it reorganizes my source tree into something with more nouns.”

*Play:* Sam holds a guarded expression toward his application source. *Listen:* LitAI watches him without a competing action.
*Focus/hold:* Application source remains in its native location.

**03.04 · LitAI:** “The default profile writes a contained Literate AI folder and leaves your native tools in charge. An earlier candidate check wrote only that folder.”

*Play:* LitAI indicates the contained framework folder in the illustrated repository. *Listen:* Sam reads the application-source and litai/ relationship.
*Focus/hold:* Application source and litai/ are siblings inside one repository.

**03.05 · Sam:** “How do I know which checks still matter?”

*Play:* Sam looks toward the status card. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* litai status.

**03.06 · LitAI:** “Status names your repository's own checks, such as make check, and where to record native evidence. This native-adoption profile keeps your native release tools in charge; it does not enable framework publication.”

*Play:* LitAI indicates the native-check handoff and holds. *Listen:* Sam reads the native-release scope label.
*Focus/hold:* Native checks and release tooling remain in charge.

**03.07 · Sam:** “My team lives in Cursor.”

*Play:* Sam looks at the two Cursor-delegate labels. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* Cursor delegate on both PLAN and APPLY.

**03.08 · LitAI:** “Then name the Cursor provider delegate on both the plan and the apply. It installs one explicit discovery rule.”

*Play:* LitAI indicates the paired delegate labels while the repository shows the explicit Cursor rule. *Listen:* Sam reads the rule and its contained framework target.
*Focus/hold:* One explicit Cursor rule; the delegate is selected on both commands.

**03.09 · Sam:** “And when it guesses wrong about my build?”

*Play:* Sam looks toward the source folder with a questioning expression. *Listen:* LitAI watches him without moving her arms.
*Focus/hold:* Existing native build.

**03.10 · LitAI:** “Adoption now detects Cargo workspaces ahead of incidental helper languages, keeps retained dependency trees out of Component discovery, and keeps bounded failure diagnostics.”

*Play:* LitAI indicates the three bounded adoption-repair cards. *Listen:* Sam reads the cards without another gesture.
*Focus/hold:* Cargo priority, dependency exclusion and bounded diagnostics.

## 04 — Where the repeated work went

**Teaching job:** Show what the source removed, and why no timing is claimed yet.
**Evidence:** [R8, R9, R10, R16, R17](RESEARCH.md#repeated-work-removed).

**04.01 · Sam:** “You said shorter cycles. Show me numbers, not adjectives.”

*Play:* Sam looks toward the empty measurement card. *Listen:* LitAI watches him.
*Focus/hold:* Fresh measurements are still required.

**04.02 · LitAI:** “Not yet. The earlier figures were not bound to the source that actually ran, so we withdrew them. Measured improvements will come from fresh qualified measurements.”

*Play:* LitAI holds beside the no-timing label with both hands at rest. *Listen:* Sam reads that qualification boundary.
*Focus/hold:* No timing claimed; earlier figures are withdrawn.

**04.03 · Sam:** “A release video that refuses to brag. That's new.”

*Play:* Sam holds a considering expression beside the scope label. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* No timing claimed.

**04.04 · LitAI:** “What I can show is the source. One validation pass now shares its pure observations instead of recomputing them for every retained guard, and observes each one again before the pass closes.”

*Play:* LitAI indicates the bounded-pass and closing-reobservation cards. *Listen:* Sam reads the relationship.
*Focus/hold:* Pure observations are shared within one pass, then observed again.

**04.05 · Sam:** “And the locked reads during a native build?”

*Play:* Sam looks toward the locked-read card. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* LOCKED READ.

**04.06 · LitAI:** “Each locked Component read and recheck runs in its own bounded pass instead of recomputing catalog coordinates for every Flavor reference. Every pinned byte is still read afresh.”

*Play:* LitAI indicates the locked-read, recheck and fresh-byte cards. *Listen:* Sam reads the fresh-byte label.
*Focus/hold:* Pinned bytes are read afresh.

**04.07 · Sam:** “And CI? It always says the critical path is someone else's fault.”

*Play:* Sam holds a questioning expression toward the CI card. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* Explicit CI records.

**04.08 · LitAI:** “CI timing now reports critical-path and runner time only when every node supplies explicit records. Full qualification also stopped repeating platform smoke modules that the Windows shards and macOS qualification already run.”

*Play:* LitAI indicates explicit timing records and the full-matrix smoke label. *Listen:* Sam reads both scope labels.
*Focus/hold:* Explicit records only; duplicate smoke rows omitted only in full qualification.

**04.09 · Sam:** “So which checks get to skip because they passed yesterday?”

*Play:* Sam looks toward the installed-check card. *Listen:* LitAI keeps her held panel pose while watching Sam.
*Focus/hold:* Installed checks still run.

**04.10 · LitAI:** “Fewer than before. Installed end-to-end checks now run in full every time and are never reused. A gate or test suite whose input coverage cannot be established is rerun instead of reused.”

*Play:* LitAI indicates the always-run and unknown-coverage rows. *Listen:* Sam reads both execution requirements.
*Focus/hold:* Installed E2E always runs; unknown coverage reruns.

## 05 — What did not get easier

**Teaching job:** Preserve review and release gates, and name what moves to 1.5.0.
**Evidence:** [R11, R12, R13, R18](RESEARCH.md#gates-and-deferrals).

**05.01 · Sam:** “So an automated source-intake review now counts as human approval?”

*Play:* Sam holds a questioning expression toward the source-intake review card. *Listen:* LitAI watches him.
*Focus/hold:* Source-intake review authority.

**05.02 · LitAI:** “No. Source-intake reviews still default to a human. You must explicitly select an authorized policy reviewer, and accepting that policy review needs a separate operator opt-in.”

*Play:* LitAI indicates human-default review, explicit policy authority and separate acceptance. *Listen:* Sam reads the three distinct labels.
*Focus/hold:* These are source-intake review gates, not forge PR approval.

**05.03 · Sam:** “And the release? Surely it ships itself now.”

*Play:* Sam looks toward the prepared-release card. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* Exact prepared candidate.

**05.04 · LitAI:** “Releases are still checked on the exact prepared candidate. Every minor or major release must also refresh its documentation and collateral, this film included, through a reviewed inventory.”

*Play:* LitAI indicates the prepared-candidate and collateral cards. *Listen:* Sam reads the reviewed-inventory label.
*Focus/hold:* Prepared-source checks and reviewed collateral.

**05.05 · Sam:** “And the machine that runs the release gate gets the keys to my repository, I suppose.”

*Play:* Sam holds a skeptical expression beside the credential-owner card. *Listen:* LitAI watches him.
*Focus/hold:* Repository-admin credential owner.

**05.06 · LitAI:** “On the custodian-backed GitHub release-runner path, the coordinator mints, confirms and retires one just-in-time runner per job. Only the coordinator holds the repository admin credential; custodian hosts run the job. That path binds pull requests to their exact head and merge commit, and refuses fork pull requests.”

*Play:* LitAI indicates the separate coordinator and custodian roles in the scoped runner contract. *Listen:* Sam reads the path and PR-binding labels.
*Focus/hold:* Custodian-backed GitHub runner path only; coordinator and runner roles stay separate.

**05.07 · Sam:** “What didn't make it?”

*Play:* Sam looks toward the 1.5.0 card. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* Approved 1.5.0 deferrals.

**05.08 · LitAI:** “With recorded approval, some work moves to one point five. That includes existing-repository delivery as the primary adoption path, declared worker routing, and the lab refresh. The release notes list the rest.”

*Play:* LitAI indicates the three approved-deferral cards. *Listen:* Sam reads the named release target.
*Focus/hold:* SDLC as primary, declared worker routing and lab refresh: 1.5.0.

## 06 — Upgrade, then the next useful step

**Teaching job:** Give the upgrade path and the first commands to run.
**Evidence:** [R14, R15](RESEARCH.md#upgrade).

**06.01 · Sam:** “I'm on one point three point one. Do I start over?”

*Play:* Sam looks toward the update-plan card. *Listen:* LitAI watches him.
*Focus/hold:* Upgrade from 1.3.1.

**06.02 · LitAI:** “No. Install one point four in a fresh virtual environment and run doctor. Then review what litai update plans for your project before you apply it.”

*Play:* LitAI indicates the wheel, doctor and UPDATE PLAN cards. *Listen:* Sam reads the review-before-apply label.
*Focus/hold:* Review litai update before applying its exact plan.

**06.03 · Sam:** “And the Standard pin in my project? I could just edit it.”

*Play:* Sam holds a questioning expression toward the Standard-binding card. *Listen:* LitAI watches him with her hands at rest.
*Focus/hold:* Standard distribution pin.

**06.04 · LitAI:** “Please don't. After an intentional wheel upgrade, use the reviewed rebind standard plan, and apply it before rebuilding.”

*Play:* LitAI indicates the reviewed REBIND PLAN and explicit APPLY cards. *Listen:* Sam reads the no-hand-edit scope label.
*Focus/hold:* Reviewed Standard rebind, then rebuild.

**06.05 · Sam:** “Doctor, a reviewed plan, my own checks. That's almost reasonable.”

*Play:* Sam holds a considering pose toward the guide and native-check cards. *Listen:* LitAI watches him without a competing gesture.
*Focus/hold:* Guide, reviewed plan and native checks.

**06.06 · LitAI:** “High praise. Every command is in the getting-started guide. The coffee remains optional.”

*Play:* LitAI holds a settled finishing pose beside the guide card. *Listen:* Sam looks toward the coffee mug with his hands at rest.
*Focus/hold:* Getting-started guide stays highlighted; coffee remains optional.

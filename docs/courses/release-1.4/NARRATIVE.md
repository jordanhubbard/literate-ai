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

**Performance notation.** Each numbered turn gives the exact speech, then the
speaker's action, the listener's response and the audience focus or hold. Phrase cues
are mapped to the recorded dialogue, never guessed. One focal action at a time. No
recurring arm wave, idle drift or canned laughter. Commands appear on screen as
labels; the soundtrack never reads flags aloud.

**Visual spine.** The shared workbench and the existing-source folder from the
1.3.1 film, a single coffee mug as a callback, and one panel per chapter. Panels
show commands and source facts with their scope labels. They are illustrations,
not terminal recordings.

## 01 — Same gates, shorter loops

**Teaching job:** Say what 1.4.0 is about and separate it from the 1.3.1 film.
**Evidence:** [R1, R2](RESEARCH.md#release-scope).

**01.01 · Sam:** “Last time you cost me eight hours of coffee breaks. What does version one point four take away from me now?”

*Play:* Sam lifts the mug as evidence of the earlier argument. *Listen:* LitAI waits
until he sets it down. *Focus/hold:* The mug beside the workbench.

**01.02 · LitAI:** “Mostly repeated work. One point four concentrates on two things: shorter pull-request cycles, and existing-repository adoption you can depend on.”

*Play:* On “two things” she reveals the two halves of the panel. *Listen:* Sam reads
both labels. *Focus/hold:* PULL REQUESTS and ADOPTION.

**01.03 · Sam:** “Shorter cycles usually means somebody quietly deleted the tests.”

*Play:* He taps the panel's checks card with suspicion. *Listen:* LitAI looks at the
card, not at him. *Focus/hold:* The checks card stays on screen.

**01.04 · LitAI:** “Not here. The checks still run. The framework stopped recomputing the same answers inside them, and it observes every reused value again before a validation pass can close.”

*Play:* She points once at the checks card, then at the reuse card. *Listen:* Sam
lowers his hand. *Focus/hold:* “Checks still run.”

**01.05 · Sam:** “And the film with the coffee?”

*Play:* He nods at the mug. *Listen:* LitAI glances at it once. *Focus/hold:* Mug.

**01.06 · LitAI:** “It stays, labelled as one point three point one history. This film describes one point four. Different release, different film.”

*Play:* She rests both hands. *Listen:* Sam accepts the distinction. *Focus/hold:*
The scope label: earlier films are history.

## 02 — Install the release, then ask the host

**Teaching job:** Show acquisition, prerequisites and the first command.
**Evidence:** [R3, R4](RESEARCH.md#installation-and-host).

**02.01 · Sam:** “Fine. Where do I start? Clone the repository and hope?”

*Play:* He mimes reaching for a terminal. *Listen:* LitAI shakes her head once.
*Focus/hold:* The empty first card.

**02.02 · LitAI:** “Start with the published wheel. Python three point eleven or newer, Git, and a fresh virtual environment. Install that exact wheel.”

*Play:* She places the PYTHON and WHEEL cards in order. *Listen:* Sam follows the
order with his eyes. *Focus/hold:* PYTHON 3.11+ and the wheel card.

**02.03 · Sam:** “And then I find out what's missing by reading a stack trace.”

*Play:* He folds his arms. *Listen:* LitAI keeps her eyeline on the panel.
*Focus/hold:* The empty third card.

**02.04 · LitAI:** “Then you run doctor. It checks the host, its native tools and coding assistant sign-in before any project is involved.”

*Play:* She reveals the litai doctor card. *Listen:* Sam leans toward it.
*Focus/hold:* litai doctor.

**02.05 · Sam:** “Do I need a coding assistant just to adopt a repository?”

*Play:* He raises one finger. *Listen:* LitAI considers the question.
*Focus/hold:* Sam.

**02.06 · LitAI:** “Minimal native adoption needs Python and Git. Model-backed generation also needs an authenticated coding assistant: Codex, Claude, Cursor Agent or OpenCode.”

*Play:* She separates the two requirement rows. *Listen:* Sam relaxes slightly.
*Focus/hold:* Adoption needs Python and Git; generation adds a coding assistant.

## 03 — Adopt without moving in

**Teaching job:** Show the read-only adoption plan, the acknowledged apply and what
it writes.
**Evidence:** [R5, R6, R7](RESEARCH.md#adoption).

**03.01 · Sam:** “My repository already has a build, a test suite, and a CI system I paid for in tears.”

*Play:* He sets his hand on the existing-source folder. *Listen:* LitAI treats the
folder with respect. *Focus/hold:* EXISTING SOURCE.

**03.02 · LitAI:** “Keep them. Onboard adopt first shows you a read-only plan. Nothing changes until you apply that exact plan with an acknowledgement.”

*Play:* She reveals PLAN, then APPLY, leaving a visible gap between them.
*Listen:* Sam reads the gap. *Focus/hold:* Read-only plan before apply.

**03.03 · Sam:** “And then it reorganizes my source tree into something with more nouns.”

*Play:* He shields the folder. *Listen:* LitAI almost smiles. *Focus/hold:* Folder.

**03.04 · LitAI:** “The default profile writes a contained Literate AI folder and leaves your native tools in charge. In our candidate check, that folder was the only thing it wrote.”

*Play:* She places a small framework folder beside his, not inside it. *Listen:* Sam
lowers his guard. *Focus/hold:* Writes only the contained folder.

**03.05 · Sam:** “How do I know which checks still matter?”

*Play:* He gestures toward the status card. *Listen:* LitAI turns to it.
*Focus/hold:* litai status.

**03.06 · LitAI:** “Status names your repository's own checks, such as make check, and where to record native evidence. Framework publication stays unselected unless you choose it.”

*Play:* She highlights the status card. *Listen:* Sam nods once. *Focus/hold:* Your
own checks remain the handoff.

**03.07 · Sam:** “My team lives in Cursor.”

*Play:* He shrugs. *Listen:* LitAI takes it as a requirement, not a complaint.
*Focus/hold:* Sam.

**03.08 · LitAI:** “Then name the Cursor provider delegate on both the plan and the apply. It installs one explicit discovery rule.”

*Play:* She adds the delegate label beneath both PLAN and APPLY. *Listen:* Sam
checks both. *Focus/hold:* The delegate on plan and apply.

**03.09 · Sam:** “And when it guesses wrong about my build?”

*Play:* He taps the folder. *Listen:* LitAI answers without moving.
*Focus/hold:* Folder.

**03.10 · LitAI:** “Adoption now detects Cargo workspaces ahead of incidental helper languages, keeps retained dependency trees out of Component discovery, and keeps bounded failure diagnostics.”

*Play:* She lists three short notes on the panel. *Listen:* Sam reads each.
*Focus/hold:* Three adoption repairs.

## 04 — Where the repeated work went

**Teaching job:** Show what the source removed, and why no timing is claimed yet.
**Evidence:** [R8, R9, R10, R16, R17](RESEARCH.md#repeated-work-removed).

**04.01 · Sam:** “You said shorter cycles. Show me numbers, not adjectives.”

*Play:* He clears space on the panel. *Listen:* LitAI accepts the challenge.
*Focus/hold:* Empty panel.

**04.02 · LitAI:** “Not yet. The earlier figures were not bound to the source that actually ran, so we withdrew them. Measured improvements will come from fresh qualified measurements.”

*Play:* She sets the scope label on the empty panel. *Listen:* Sam blinks.
*Focus/hold:* “No timing claimed.”

**04.03 · Sam:** “A release video that refuses to brag. That's new.”

*Play:* He taps the scope label. *Listen:* LitAI agrees before answering.
*Focus/hold:* The scope label.

**04.04 · LitAI:** “What I can show is the source. One validation pass now shares its pure observations instead of recomputing them for every retained guard, and observes each one again before the pass closes.”

*Play:* She places the validation-pass card. *Listen:* Sam reads it.
*Focus/hold:* VALIDATION PASS.

**04.05 · Sam:** “And the locked reads during a native build?”

*Play:* He leans in. *Listen:* LitAI turns to the locked-read card.
*Focus/hold:* LOCKED READ.

**04.06 · LitAI:** “Each locked Component read and recheck runs in its own bounded pass instead of recomputing catalog coordinates for every Flavor reference. Every pinned byte is still read afresh.”

*Play:* She places the locked-read card. *Listen:* Sam raises his eyebrows.
*Focus/hold:* LOCKED READ beside CHECKS STILL RUN.

**04.07 · Sam:** “And CI? It always says the critical path is someone else's fault.”

*Play:* He points at a CI card. *Listen:* LitAI keeps a straight face.
*Focus/hold:* CI card.

**04.08 · LitAI:** “CI timing now reports critical-path and runner time only when every node supplies explicit records. Full qualification also stopped repeating platform smoke modules that the Windows shards and macOS qualification already run.”

*Play:* She marks the explicit-records card. *Listen:* Sam reads it.
*Focus/hold:* Explicit records only; no repeated smoke modules.

**04.09 · Sam:** “So which checks get to skip because they passed yesterday?”

*Play:* He taps the CHECKS STILL RUN card. *Listen:* LitAI waits for him to finish.
*Focus/hold:* CHECKS STILL RUN.

**04.10 · LitAI:** “Fewer than before. Installed end-to-end checks now run in full every time and are never reused. A gate or test suite whose input coverage cannot be established is rerun instead of reused.”

*Play:* She underlines the CHECKS STILL RUN card once. *Listen:* Sam lowers his
hand. *Focus/hold:* Installed checks always run; unknown coverage is rerun.

## 05 — What did not get easier

**Teaching job:** Preserve review and release gates, and name what moves to 1.5.0.
**Evidence:** [R11, R12, R13, R18](RESEARCH.md#gates-and-deferrals).

**05.01 · Sam:** “So with all that repeated work gone, I can finally approve my own pull requests.”

*Play:* He reaches for an APPROVE card. *Listen:* LitAI moves it out of reach.
*Focus/hold:* APPROVE card.

**05.02 · LitAI:** “No. The human-only review default remains. An authorized policy reviewer must be selected explicitly, and operator acceptance is a separate opt-in.”

*Play:* She sets the REVIEW card back in place. *Listen:* Sam lets it go.
*Focus/hold:* Human-only review default.

**05.03 · Sam:** “And the release? Surely it ships itself now.”

*Play:* He gestures at the RELEASE card. *Listen:* LitAI shakes her head once.
*Focus/hold:* RELEASE card.

**05.04 · LitAI:** “Releases are still checked on the exact prepared candidate. Every minor or major release must also refresh its documentation and collateral, this film included, through a reviewed inventory.”

*Play:* She adds the COLLATERAL card beside RELEASE. *Listen:* Sam glances at the
camera. *Focus/hold:* Reviewed inventory.

**05.05 · Sam:** “And the machine that runs the release gate gets the keys to my repository, I suppose.”

*Play:* He points at the RELEASE CHECK card. *Listen:* LitAI shakes her head once.
*Focus/hold:* RELEASE CHECK card.

**05.06 · LitAI:** “No. The coordinator mints, confirms and retires one just-in-time runner per job, and only the coordinator holds the repository admin credential. Hosts set up with the release runner custodian just run it. A pull request run is bound to its exact head and merge commit, and fork pull requests are refused.”

*Play:* She separates the RELEASE CHECK card from the hand that placed it.
*Listen:* Sam follows the split. *Focus/hold:* The coordinator mints, confirms and
retires; the custodian hosts run.

**05.07 · Sam:** “What didn't make it?”

*Play:* He opens his hands. *Listen:* LitAI turns to the deferral card.
*Focus/hold:* 1.5.0 card.

**05.08 · LitAI:** “With recorded approval, some work moves to one point five. That includes existing-repository delivery as the primary adoption path, declared worker routing, and the lab refresh. The release notes list the rest.”

*Play:* She places three short deferral labels under 1.5.0. *Listen:* Sam reads them.
*Focus/hold:* Deferred to 1.5.0.

## 06 — Upgrade, then the next useful step

**Teaching job:** Give the upgrade path and the first commands to run.
**Evidence:** [R14, R15](RESEARCH.md#upgrade).

**06.01 · Sam:** “I'm on one point three point one. Do I start over?”

*Play:* He holds the existing-source folder. *Listen:* LitAI shakes her head.
*Focus/hold:* Folder.

**06.02 · LitAI:** “No. Install one point four in a fresh virtual environment and run doctor. Then review what litai update plans for your project before you apply it.”

*Play:* She places the WHEEL, DOCTOR and UPDATE PLAN cards. *Listen:* Sam relaxes
his grip. *Focus/hold:* Review the update plan first.

**06.03 · Sam:** “And the Standard pin in my project? I could just edit it.”

*Play:* He reaches toward a PIN card. *Listen:* LitAI raises one hand.
*Focus/hold:* PIN card.

**06.04 · LitAI:** “Please don't. After an intentional wheel upgrade, use the reviewed rebind standard plan, and apply it before rebuilding.”

*Play:* She replaces the PIN card with REBIND PLAN and APPLY. *Listen:* Sam withdraws
his hand. *Focus/hold:* Never hand-edit the pin.

**06.05 · Sam:** “Doctor, a reviewed plan, my own checks. That's almost reasonable.”

*Play:* He arranges the cards himself. *Listen:* LitAI watches him do it.
*Focus/hold:* Sam's arranged cards.

**06.06 · LitAI:** “High praise. Every command is in the getting-started guide. The coffee remains optional.”

*Play:* She rests. *Listen:* Sam picks up the mug, beside the cards rather than in
place of them. *Focus/hold:* Useful commands held on screen.

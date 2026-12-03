# Claim ledger for Shorter Loops, Same Gates

Every factual line in the [narrative](NARRATIVE.md) cites one of the claims below.
The sources are in this repository at the 1.4 collateral candidate (`cb9073b2c` plus
documentation-only collateral commits). R17 and R18 were added, and every other
claim rechecked unchanged, when the 1.4.0 highlights were refreshed against
`7b7384e2b` and the release runner's head and execution binding (D82). The film makes no adoption-rate,
market-share, benchmark or timing claim. Product claims never come from commit
messages; performance lines cite the source that changed.

## Release scope

- **R1** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "1.4.0 highlights": 1.4.0 concentrates on shorter pull-request cycles and dependable existing-repository adoption. One validation pass shares its pure observations, observes every reused value again before closing, and refuses the pass if any value changed.
- **R2** [Courses index](../README.md) and the [1.4 collateral plan](../../roadmap/1.4-release-collateral.md): the 1.3.1 film is retained as labelled history and is not a 1.4 recording.

## Installation and host

- **R3** [Getting started](../../user/getting-started.md), "Prepare the host": install the exact published wheel into a virtual environment; Python 3.11 or newer (`pyproject.toml` `requires-python = ">=3.11"`), Git and Git LFS; `litai doctor` reports configuration paths, native tools and coding-CLI authentication without requiring a project.
- **R4** [Host-preflight authority](https://github.com/jordanhubbard/literate-ai/blob/main/skills/agent/preflight-host-toolchains/SKILL.md) and [installation baseline](../../user/installation.md), also reflected in [Getting started](../../user/getting-started.md): minimal native adoption needs Python, Git and Git LFS; model-backed generation additionally needs an authenticated Codex, Claude, Cursor Agent or OpenCode CLI.

## Adoption

- **R5** [Getting started](../../user/getting-started.md) and [SKILL.md](https://github.com/jordanhubbard/literate-ai/blob/main/SKILL.md): `litai onboard adopt` shows a read-only plan; `--apply --acknowledge --expect-plan PLAN_ID` applies that exact plan; native adoption installs a minimal `litai/` profile and leaves native tools in charge.
- **R6** [Collateral review record](../../../verification/release-collateral-1.4-review.json), `command_checks`: on a wheel built from `cb9073b2c`, adopt plan and apply exited 0, apply wrote only `litai/`, and `litai status --project` named `make check` as the native handoff with framework publication unselected. The minimal native profile refuses framework release execution; selecting a publication option alone does not grant the required authority (getting-started guide, native-adoption limitations). `--provider-delegate cursor` was required on both plan and apply and installed `.cursor/rules/literate-ai.mdc`. This is one candidate fixture, not a qualification of every repository.
- **R7** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Existing-repository adoption": Cargo workspaces detected ahead of incidental helper languages; retained dependency trees kept out of Component discovery; bounded failure diagnostics kept; one explicit Cursor discovery rule; status names the repository's own checks and where to record native evidence.

## Repeated work removed

- **R8** [`src/literate_ai/projects.py`](../../../src/literate_ai/projects.py) `project_observation_pass` and `_require_project_observation_pass_current` (added in `b39a27a10`): one validation pass shares pure observations (manifest context and read, contained catalog coordinates, validated skill catalog); atomic writers and bounded role captures bypass it; on close each reused value is observed again with no pass active and any difference refuses the pass.
- **R9** [`src/literate_ai/adapters/locked_generation_authority.py`](../../../src/literate_ai/adapters/locked_generation_authority.py) `_locked_authority_observation_pass` (added in `b126dab44`): each locked Component catalog load, lock read and `require_unchanged` recheck runs inside its own observation pass instead of recomputing contained catalog coordinates for every Flavor reference; every pinned byte is still read afresh, and a project change during the call fails closed as `component_lock.project_changed`.
- **R10** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights): CI timing reports critical-path and runner time only from explicit dependency or runner records; full qualification no longer repeats platform-smoke modules that the Windows test shards and macOS qualification already run.
- **R16** [Performance observations record](../../../verification/performance-observations-1.4.json) and [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights): the speed-up figures earlier drafts quoted from commit messages were withdrawn because none was bound to the source that ran; 1.4.0 makes no timing claim, and measured improvements will be reported from fresh qualified measurements. The record's retained logs are mixed-source, unqualified historical evidence, not a speed-up.

- **R17** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Less repeated work in pull-request cycles", and the [1.4.0 detailed changes](https://github.com/jordanhubbard/literate-ai/blob/main/release-notes/1.4.0-changes.md): installed end-to-end checks always run in full and are never reused; generic gates and Python suites whose input coverage cannot be established are rerun instead of reused, and tested-pin bindings are authenticated when they are used.

## Gates and deferrals

- **R11** [Source-intake review](../../user/source-to-specification.md), with the CHANGELOG “Releases and review” summary: source-intake reviews default to human authority. Authorized-policy authority and its actual actor must be selected explicitly; acceptance needs a separate operator opt-in. Policy records do not represent human approval, forge PR self-approval or operator security acceptance.
- **R12** [Release skill](https://github.com/jordanhubbard/literate-ai/blob/main/skills/agent/release-project/SKILL.md) steps 3 and 4: `litai release check` runs on the exact clean prepared commit; every release refreshes its user-facing documentation and collateral through a reviewed inventory before preparation. [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights) states this for every minor or major release.
- **R13** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Deferred to 1.5.0": with recorded user approval, existing-repository delivery as the primary adoption path (SDLC-001), declared execution-worker routing and the lab authority refresh, among others, move to 1.5.0.

- **R18** `src/literate_ai/adapters/release_runner_minting.py` and `release_runner_admission.py`, with the CHANGELOG and detailed changes (D56, D82): in the custodian-backed GitHub release-runner contract, the coordinator mints, confirms and retires one JIT runner per job and alone holds the repository-admin credential. A same-repository PR binds its API head and executed merge commit with parents exactly `[base, head]`; drift, forks and unsupported events refuse that path. The modules mark activation as separately reviewed; this is not universal native-host/worker behavior or proof of deployed hosts. The [CI profile draft](../../architecture/ci-profile-selection-component.md) is explanatory and unaccepted. Signed receipt policy remains a separate optional contract.

## Upgrade

- **R14** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Upgrading from 1.3.1": install 1.4.0 into a fresh Python 3.11-or-newer environment and run `litai doctor`; for an existing 1.3.1 root-layout project, review the `litai update` plan, then apply that exact plan by running the exact `apply_command` the plan returns (it repeats `--apply --acknowledge --expect-plan` with the plan identity and, when bound, `--provenance-time`). 1.4.0 requires this migration into `litai/`; it is still being implemented ([project layout](https://github.com/jordanhubbard/literate-ai/blob/main/docs/user/project-layout.md#upgrading-a-131-project-with-litai-update)). Turn 06.02 claims only the review-before-apply step until the migration lands.
- **R15** Same section and [SKILL.md](https://github.com/jordanhubbard/literate-ai/blob/main/SKILL.md): after an intentional non-editable wheel upgrade, use the reviewed `litai project lifecycle rebind-standard` plan and apply before rebuilding; never hand-edit a Standard distribution pin.

## Reconciliation before release

The 1.4.0 highlights were refreshed against `7b7384e2b` and D82 in the final source
batch. That refresh added turns 04.09, 04.10, 05.05 and 05.06 (R17, R18) and
renumbered the former 05.05 and 05.06 as 05.07 and 05.08; no other claim above
changed. No turn has been recorded with the approved cast, so nothing is
re-recorded. If the highlights change again before `litai release prepare`, change
the narrative and re-record only the affected turns.

## Current source and renderer correction review

Reviewed against source `28f9c0a8c7b23e65e2381c7b6f29155600185258`; this is a
source review, not final-candidate qualification or approval of a recording.

- **R3/R4 scope:** Git and Git LFS are one repository-materialization baseline
  on every supported OS. Doctor reports the selected coding-CLI authentication
  state; configured credentials and unknown provider-managed state are not proof
  that a credential is valid (`operator_status.py`, `coding_cli.py`).
- **R6 scope:** the `cb9073b2c` write census remains one earlier fixture. Re-run
  acquisition, doctor, acknowledged adoption, native status and the Cursor delegate
  from the final noneditable candidate; do not relabel that historical receipt.
- **R11 scope:** [source-intake review](../../user/source-to-specification.md)
  defaults to human authority. Authorized-policy review is explicitly selected,
  truthfully attributed and separately opted into at acceptance. It is not human
  approval, forge PR self-approval or operator security acceptance.
- **R18 scope:** `release_runner_minting.py` and `release_runner_admission.py`
  describe the custodian-backed GitHub runner contract. Fork refusal and exact
  head/merge binding apply to that path; native host/worker qualification does not
  universally mint JIT runners. The component document is an unaccepted draft,
  and source presence proves no host activation. The film activates nothing.
- **R14/R15 scope:** final 1.3.1-to-1.4 containment migration and reviewed Standard
  rebind still need their own installed qualification. The film shows review
  before apply and never claims that the whole migration has passed.

The renderer now selects its view, factual labels, repository diagram, focal
card and held speaker/listener pose by exact turn ID. The complete recorded
utterance is the cue; the existing preparer supplies its measured boundaries.
There is no intra-utterance phrase-alignment claim. The full 46-turn render,
caption fit, motion/static comparison and human listening, viewing, factual and
accessibility review remain required on the final combined candidate.

Pose changes start at measured utterance cues and use a bounded rig travel speed
to settle continuously. Unchanged targets keep their pose; they do not restart
a reach on each line. This is authored rig motion, not inferred phrase alignment.
The existing capture check for continuous hand positions remains unchanged.

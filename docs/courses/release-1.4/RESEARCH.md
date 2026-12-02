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

- **R3** [Getting started](../../user/getting-started.md), "Prepare the host": install the exact published wheel into a virtual environment; Python 3.11 or newer (`pyproject.toml` `requires-python = ">=3.11"`) and Git; `litai doctor` reports configuration paths, native tools and coding-CLI authentication without requiring a project.
- **R4** [Getting started](../../user/getting-started.md): minimal native adoption needs Python and Git; model-backed generation additionally needs an authenticated Codex, Claude, Cursor Agent or OpenCode CLI.

## Adoption

- **R5** [Getting started](../../user/getting-started.md) and [SKILL.md](https://github.com/jordanhubbard/literate-ai/blob/main/SKILL.md): `litai onboard adopt` shows a read-only plan; `--apply --acknowledge --expect-plan PLAN_ID` applies that exact plan; native adoption installs a minimal `litai/` profile and leaves native tools in charge.
- **R6** [Collateral review record](../../../verification/release-collateral-1.4-review.json), `command_checks`: on a wheel built from `cb9073b2c`, adopt plan and apply exited 0, apply wrote only `litai/`, and `litai status --project` named `make check` as the native handoff with framework publication unselected. `--provider-delegate cursor` was required on both plan and apply and installed `.cursor/rules/literate-ai.mdc`. This is one candidate fixture, not a qualification of every repository.
- **R7** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Existing-repository adoption": Cargo workspaces detected ahead of incidental helper languages; retained dependency trees kept out of Component discovery; bounded failure diagnostics kept; one explicit Cursor discovery rule; status names the repository's own checks and where to record native evidence.

## Repeated work removed

- **R8** [`src/literate_ai/projects.py`](../../../src/literate_ai/projects.py) `project_observation_pass` and `_require_project_observation_pass_current` (added in `b39a27a10`): one validation pass shares pure observations (manifest context and read, contained catalog coordinates, validated skill catalog); atomic writers and bounded role captures bypass it; on close each reused value is observed again with no pass active and any difference refuses the pass.
- **R9** [`src/literate_ai/adapters/locked_generation_authority.py`](../../../src/literate_ai/adapters/locked_generation_authority.py) `_locked_authority_observation_pass` (added in `b126dab44`): each locked Component catalog load, lock read and `require_unchanged` recheck runs inside its own observation pass instead of recomputing contained catalog coordinates for every Flavor reference; every pinned byte is still read afresh, and a project change during the call fails closed as `component_lock.project_changed`.
- **R10** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights): CI timing reports critical-path and runner time only from explicit dependency or runner records; full qualification no longer repeats platform-smoke modules that the Windows test shards and macOS qualification already run.
- **R16** [Performance observations record](../../../verification/performance-observations-1.4.json) and [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights): the speed-up figures earlier drafts quoted from commit messages were withdrawn because none was bound to the source that ran; 1.4.0 makes no timing claim, and measured improvements will be reported from fresh qualified measurements. The record's retained logs are mixed-source, unqualified historical evidence, not a speed-up.

- **R17** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Less repeated work in pull-request cycles", and the [1.4.0 detailed changes](https://github.com/jordanhubbard/literate-ai/blob/main/release-notes/1.4.0-changes.md): installed end-to-end checks always run in full and are never reused; generic gates and Python suites whose input coverage cannot be established are rerun instead of reused, and tested-pin bindings are authenticated when they are used.

## Gates and deferrals

- **R11** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Releases and review": the human-only review default remains; an authorized-policy reviewer must be selected explicitly; operator acceptance is a separate opt-in.
- **R12** [Release skill](https://github.com/jordanhubbard/literate-ai/blob/main/skills/agent/release-project/SKILL.md) steps 3 and 4: `litai release check` runs on the exact clean prepared commit; every release refreshes its user-facing documentation and collateral through a reviewed inventory before preparation. [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights) states this for every minor or major release.
- **R13** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Deferred to 1.5.0": with recorded user approval, existing-repository delivery as the primary adoption path (SDLC-001), declared execution-worker routing and the lab authority refresh, among others, move to 1.5.0.

- **R18** [CHANGELOG.md](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights), "Releases and review", the [1.4.0 detailed changes](https://github.com/jordanhubbard/literate-ai/blob/main/release-notes/1.4.0-changes.md) (D56, D82) and the [CI profile selection draft](../../architecture/ci-profile-selection-component.md): the coordinator mints, confirms and retires one just-in-time release runner per job and alone holds the repository-admin credential; hosts set up with the release-runner custodian only run it. A same-repository pull request run binds its API head and the merge commit it executes, whose parents are exactly `[base, head]`; any later move is refused, as are fork pull requests and events other than `push`, `workflow_dispatch` and `pull_request`. The film does not narrate signed release evidence, which applies only to projects that enable the optional `authenticated_receipt` policy.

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

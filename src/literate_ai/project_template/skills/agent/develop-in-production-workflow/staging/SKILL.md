---
name: develop-in-staging-workflow
description: "The middle agent development posture -- an implementation-complete batch receives one coordinated repair wave over its consolidated defect list, then one broad native, platform and installed qualification and one full remote CI pass before merge. Nested inside develop-in-production-workflow: inherits that baseline and only narrows when full verification happens. Use when landing several related pull requests together or integrating parallel forks before a shared branch."
metadata:
  author: Literate AI maintainers <literate-ai-maintainers@users.noreply.github.com>
---

# Develop in staging workflow

Inherits `../SKILL.md` (production) and `../../SKILL.md` (agent catalog). This
directory is nested inside production: the same fail-closed rules, except the
remote matrix runs once per *batch* rather than once per *change*.
`workflows/production/staging/workflow.md` is the matching generation workflow.

## Delta from production

1. A batch arrives from `staging/dev/` implementation complete for its whole
   recorded scope, with its consolidated defect list.
2. Repair the whole consolidated list in one coordinated repair wave over the
   batch. Then freeze the repaired combined candidate's source and artifact
   identities before any qualification runs.
3. On that frozen candidate, run the complete local suite and the broad native,
   platform and installed checks once, then push. Nothing in the batch is
   landed until the batch is. Collect the results of every independent planned
   check and cell on the same frozen candidate before forming the repair list.
   Each command keeps its own fail-fast, deadline and dependency rules; record
   every failure and every prerequisite that did not run. Do not start repairs
   on the first independent failure while other planned reports are pending,
   and do not add unchanged retries. Record qualification against the frozen
   identities only after its checks pass.
4. Require the full remote CI matrix on the consolidated push before merging to
   the default branch. Do not merge on local-only confidence.
5. Gather every failure from that qualification into the next consolidated
   defect list and fix forward in the next repair wave, then refreeze and
   requalify. This is not a promise of one pass. Do not greenwash, land early or
   silently drop a failing piece to avoid another wave.

Batching never weakens quality, authorization, deadlines, coverage or
assertions. Production's per-change gate still applies to anything already
published; published state is never batched. Work still being implemented
stays in `staging/dev/`.

---
name: develop-in-dev-workflow
description: "The fastest, innermost agent development posture -- verify locally, iterate freely, and treat the remote CI matrix as an async confirmation rather than a per-step gate. Nested inside staging and production: this skill only defers when full verification happens, never skips what those outer postures ultimately require."
metadata:
  author: Literate AI maintainers <literate-ai-maintainers@users.noreply.github.com>
---

# Develop in dev workflow

Inherits `../SKILL.md` (staging), `../../SKILL.md` (production), and
`../../../SKILL.md` (agent catalog). Innermost loop. Matching generation
workflow: `workflows/production/staging/dev/workflow.md`.

## Delta from staging

0. At the beginning of this cycle, follow `survey-peer-work/SKILL.md`
   (`--when start`). Prefer an already-green PR over starting a duplicate
   branch.
1. Implement inside a recorded batch (below). Run affected fast checks (unit
   tests, lint/format, the project's fast gate for the touched files) and cheap
   targeted counterexamples while you work.
2. Keep iterating locally while you are the only one touching this work. Do not
   push to a shared branch just to get a CI opinion on something still in flux.
3. When the batch is implementation complete, hand it with its consolidated
   defect list to staging's repair wave and consolidation. A batch of one still
   consolidates, re-verifies locally against the push target, then pushes.
4. Never treat a local pass as enough for published or tagged state — that is
   production, regardless of how small the change looks.
5. Before landing, follow `survey-peer-work/SKILL.md` (`--when end`) so leftover
   worktrees and branches are collected into this PR, then follow
   `land/SKILL.md`. Keep `## Unreleased` current as the queue item closes;
   `release prepare` only promotes that section.

## Implementation batches

Batch implementation ahead of repairs, so broad checks run once per repaired
batch rather than once per fix. Record each batch in the work queue
(`record-user-directed-work`) with:

- **Scope:** a bounded, agreed scope and its dependency order. Never narrow or
  defer scope to reach the boundary.
- **Ownership:** one owner per file within the batch.
- **Exit:** implementation complete for the whole batch scope.
- **Defects:** one consolidated list of findings from implementation and review,
  kept in the queue rather than in conversation.
- **Identities:** freeze the candidate's source and artifact identities before
  qualification, and record qualification against them only after its checks
  pass. A result binds only the identity it ran on.
- **Results:** per independent planned check or cell on the frozen candidate,
  its outcome, each failure, and each prerequisite that did not run. Fail-fast
  commands stay fail-fast; the coordinator aggregates across them.

Repair a defect immediately only when it blocks implementing the rest of the
batch or safe continued work. Otherwise add it to the list for staging's single
coordinated repair wave. Do not start broad native, platform, installed, review
or re-pin loops per fix; checks already running on a frozen identity finish
unchanged.

This project's `agent_development_workflow` defaults to `"dev"` when the field is
absent. Escalate to staging or production when their "when you are here" rules
apply.

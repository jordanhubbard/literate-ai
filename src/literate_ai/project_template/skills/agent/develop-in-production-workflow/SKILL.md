---
name: develop-in-production-workflow
description: "The strictest, outermost agent development posture -- every change to published state individually verified against the full remote CI matrix before it lands, formal evidence retained, published state never batched or force-pushed. Use when working directly against a tagged release, a hotfix to already-published state, or any change whose blast radius the agent cannot fully verify locally. Nested staging and dev skills batch unpublished implementation ahead of one coordinated repair wave and narrow when verification happens; they never skip what this skill requires."
metadata:
  author: Literate AI maintainers <literate-ai-maintainers@users.noreply.github.com>
---

# Develop in production workflow

Inherits `../SKILL.md`. This directory is the outer development posture. Nested
`staging/` and `staging/dev/` are deltas, not independent copies.
`workflows/production/workflow.md` is the matching generation workflow.

Run `litai project guidance --operation develop` before changing the tree. Obey
its requirements and exact argv; report every named failure or skip rather than
substituting ambient Git or forge commands.

## Formal evidence

- Follow `skills/agent/release-project/SKILL.md` when the work is a release.
  `litai release` owns the mechanics; this skill owns the production posture.
- Retain verification evidence in `docs/roadmap/active-work.md` and the changelog,
  not only in conversation. Never generate product claims from commit messages.

## Published state stays unbatched

Tags, releases, published heads and already-published artifacts pass this
posture's gates one change at a time. The implementation batches and repair
waves in `staging/` and `staging/dev/` end at an unpublished candidate; they
never relax, defer or combine a published-state gate.

Escalate routine work when it targets published state or has a blast radius that
cannot be verified locally. Preserve evidence and never rewrite published history.

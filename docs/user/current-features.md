# Current features and release posture

This page is the version-aware map of Literate AI's operator-visible features. It
describes **1.4.0**. The [1.4.0 release highlights](https://github.com/jordanhubbard/literate-ai/blob/main/CHANGELOG.md#140-highlights)
list what changed since 1.3.1. A feature described here may be newer than an older
wheel you have installed. Use the
[release page](https://github.com/jordanhubbard/literate-ai/releases/latest) for
published artifacts and the [active queue](../roadmap/active-work.md) for unfinished
qualification.

## Available in 1.4.0

| Capability | What it provides | Start here |
| --- | --- | --- |
| Reviewed onboarding | Read-only plans and acknowledged application for new and existing repositories through `litai onboard create` and `litai onboard adopt`. | [Getting started](getting-started.md) |
| Readable authority | Markdown Component specifications, selected Flavors, pinned skills, workflows, routing, and lifecycle drivers form the exact generation recipe. | [Core concepts](concepts.md) |
| Exact Component DAGs | Projects inherit and compose versioned Components, Flavors, skills, assets, and repository sources without flattening their ownership. | [Components and versioning](components-and-versioning.md) |
| Evidence-gated lifecycle | `verify`, `lock`, `plan`, `build`, `test`, `run`, `package`, `rebuild`, and `release` retain independently checkable identities and receipts. | [Framework flow](framework-flow.md) |
| Multi-language targets | Cataloged language Flavors cover C++, Elixir, Go, JavaScript, Python, Rust, Swift, TypeScript, and Zig. Bazel and Make are the primary build-system pair; Cargo, CMake, Mix, and repo-man are also cataloged for bounded profiles. | [Flavors and targets](flavors-and-targets.md) |
| Native and remote execution | Local, SSH, and private command workers share typed lifecycle requests, capability checks, and immutable artifact boundaries across Linux, macOS, and Windows. | [Test matrix](test-matrix.md) |
| Retained-source adoption | Existing source remains release authority while a reviewed specification is drafted and repeatedly qualified; wrapping a repository never claims automatic conversion. | [Source to specification](source-to-specification.md) |
| CycloneDX and package custody | Source and resolved dependency graphs, cache identities, package plans, constructed bytes, and independent package verification remain distinct. | [Caches, packages, and publication](caches-packages-publication.md) |
| HTML repository explorer | A generated, single-file, provenance-bound view of effective repositories, Components, Flavors, skills, identities, and selected source excerpts. | [HTML repository explorer](html-repository-explorer.md) |
| Explicit release goals | Release publication checks a machine-readable goal ledger; incomplete work must finish or move only with recorded approval and a named future release. | [Project releases](../architecture/project-releases.md) |

## 1.4.0 emphasis

1.4.0 extends the same authority and evidence model rather than introducing a second
orchestration system. Its priority is the time a change takes to move through a pull
request in a Literate AI–managed repository:

- A validation pass, and each locked Component read and recheck, share bounded
  observations instead of recomputing them. Every reused value is observed again
  before the pass closes, and a change fails closed.
- CI reports critical-path and runner time only from explicit dependency and runner
  records. Full qualification no longer repeats duplicate platform-smoke jobs.
- Native adoption keeps retained trees out of Component discovery and planning
  telemetry out of the reviewed target. It preserves Git custody, rolls back failed
  lift-shift parity, and can install an explicit Cursor discovery rule.
- Required before publication and still being implemented: `litai update` contains
  an existing 1.3.1 project under `litai/` through one reviewed plan and an
  acknowledged `--apply`, and reports renewed evidence and pending qualification
  separately. See
  [upgrading a 1.3.1 project](project-layout.md#upgrading-a-131-project-with-litai-update).

## Deferred to 1.5.0

With [recorded user approval](../../verification/1.4.0-approved-deferrals.json), these
programs move to 1.5.0. Commands that exist for them are development surfaces, not
1.4.0 release claims:

- existing-repository delivery as the primary adoption path (derived-project `litai/`
  containment and migration through `litai update` returned to 1.4.0 at the user's
  direction on 2026-11-30);
- declared execution-worker routing, command-worker reachability and worker
  telemetry;
- bounded cost for repeated SDK, retained, HTML and native observations, and native
  Windows wheel timing;
- large retained catalogs, relocated retained layouts, per-unit retained packages and
  hierarchical retained-tree cards;
- qualified native child addition and revision, retained Python bridges, retained
  receipt promotion and public retained SDK producers;
- shadow-repository qualification, project-scoped worktree placement, native Windows
  ARM64 host installation and the lab authority refresh.

The 1.3.1 patch line has its own published release record and historical goal
manifest. 1.4.0 does not retroactively change that release's qualification.

## Deliberate boundaries

- Generated source is not trusted merely because a model produced it or its own tests
  pass. Independent acceptance and current receipts remain required.
- The HTML explorer is an authority and provenance browser, not a general source-code
  IDE with symbol navigation.
- FreeBSD support is active work, not a fourth qualified first-class platform yet.
- Source-to-specification translation does not retire original-source authority until
  repeated clean regeneration and parity evidence satisfy the promotion contract.
- Catalog presence is not universal qualification. A Flavor can be available for a
  bounded profile while broader native, installed, worker, or publication evidence
  remains open.

## Learn by making strange things

The [visual labs](https://github.com/jordanhubbard/literate-ai/blob/main/labs) are six progressively composed, free-standing examples.
They begin with a grumpy counter and end with a component cathedral combining math,
physics, 3D projection, music, audio, and video capture. Each lab exposes its readable
lab specification, illustrative lesson flow and exact bundled source beside the
running artifact. The surrounding-harness panel distinguishes authored browser
implementation from actual canonical Flavor and lifecycle selection. Canonical
progressive curriculum work is deferred to 1.5.0 under LAB-AUTHORITY-001. The labs
remain the published 1.3.1 curriculum.

# ADR 0088: Explicit On-Demand Derived Indexing with Automatic Intelligence Disabled

- Status: Accepted
- Date: 2026-12-11
- Decision owners: literate-ai maintainers
- Issue: [#146](https://github.com/jordanhubbard/literate-ai/issues/146)
- Partially amends: [ADR 0019](0019-opt-in-external-source-intelligence.md)

## Context

A project can intentionally select `source_intelligence.provider_id: none` with
every automatic source-intelligence stage `off`, yet an operator may explicitly
want a local derived CodeGraph index without enabling automatic indexing or
mutating project policy.

Accepted ADR 0019 stated that a project using `none` never discovers, invokes,
or reports an external provider and restricted `litai project source-intelligence
sync|check` to a configured provider. Supporting one-invocation explicit derived
indexing for `none` projects requires amending that restriction while preserving
all default-off guarantees for ordinary lifecycle commands.

## Decision

1. **One-invocation `--on-demand` opt-in**:
   - Add `--on-demand` to `litai project source-intelligence sync` and
     `litai project source-intelligence check`.
   - Without `--on-demand`, `provider_id: none` continues to fail closed with
     `project.source_intelligence_disabled` without discovering or invoking any
     executable, and names the exact `--on-demand` command while distinguishing
     it from changing automatic project policy.
   - With `--on-demand` and `provider_id: none`, explicitly select the supported
     `codegraph-cli` adapter for this invocation only using the shared framework
     defaults (`codegraph`, minimum version `1.1.1`, `.codegraph/codegraph.db`)
     plus optional `--binary`. Never rewrite `literate.project.json`, stage
     modes, authority pins, receipts, `.gitignore`, or agent entrypoints.
   - With `--on-demand` and configured `codegraph-cli`, preserve the project's
     configured command, minimum version, artifact path, stage policy, and
     result schema verbatim; `--on-demand` cannot weaken configured enforcement.
2. **Private bounded projection and atomic DB-only publication**:
   - `sync --on-demand` runs the external indexer against a bounded private
     source snapshot so ancillary provider writes (config, hooks, instructions)
     can never enter the project root.
   - Only the SQLite-backed derived database is extracted, revalidated against
     an independent source projection at a distinct path to prove portability
     without ancillary files, and atomically published to
     `.codegraph/codegraph.db` after re-checking that neither project source nor
     the destination changed concurrently.
   - `check --on-demand` verifies `.codegraph/codegraph.db` read-only and
     creates no project output.
   - Refusals (missing/old binary, timeout, output overrun, non-portable or
     malformed database, unsafe/symlinked destination, concurrent edits, or
     interrupted publication) preserve the previous index and all project files.
3. **Versioned explicit-operation result**:
   - Explicit `--on-demand` invocations against `provider_id: none` return
     `literate-ai/source-intelligence-on-demand-result@1`, distinguishing
     `configured_provider_id: "none"`, `effective_provider_id: "codegraph-cli"`,
     `policy_unchanged: true`, unchanged `automatic_stages`, `lifecycle_receipt:
     false`, and the bounded derived-index observation.

## Consequences

- Default initialization, validation, verification, generation, and rebuild
  preserve the dependency-free automatic-off guarantee from ADRs 0016 and 0019,
  even when a local `.codegraph/codegraph.db` exists.
- Operators gain a bounded, auditable on-demand derived index workflow without
  converting project policy or leaking provider-authored files into source
  authority.

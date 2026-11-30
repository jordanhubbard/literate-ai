# ADR 0080: Continue from admitted source in the admitting command

- Status: Accepted as a bounded implementation decision; source, emitted API and tests remain subject to independent frozen-head review
- Date: 2026-11-30
- Decision owners: directing user and literate-ai maintainers
- Roadmap: existing TEST-CACHE-001 (S5 prerequisite facts, S5b selection eligibility, S5c producer handoff); all nine rows and full release scope remain open
- Governance: [ADR 0006](0006-significant-feature-request-governance.md)
- Numbering: Originally 0077, then 0078; renumbered 0080 because main's 0077 (standalone semantic unit execution) and the S4c 0078 and S4d 0079 decisions hold those numbers. The decision is unchanged.
- Approval: The independent reviewer's S5 next-slice decision record settled the public surface, pin catalog, event and ordering choices below under the directing user's release-resumption authorization for outstanding roadmap work. It activates no trust, skip, reuse or release claim.

## Context

`litai generate --admit` verifies generated source and publishes source-only
accepted membership. A later `litai rebuild --from-accepted-source` restores
that membership and checks it for each worker. Public-path tests showed:

- generate's prepared node and rebuild's prepared node bind equal Component
  lock, generation plan, generation key, Flavor set and skill closure;
- the admission orchestration request identity is deterministic over locked
  authority, so it is equal across invocations and cannot establish that a
  member is fresh;
- an explicitly selected generated member was refused, because selections were
  keyed by a derivation key that binds a transaction-local planned request
  (fixed separately by keying selections with the accepted-source lookup).

Test-cache scheduling needs admission events that only the real producer
emits in the current invocation, without trusting restored members, user
selections or replayed identifiers.

## Decision

Add an explicit opt-in, `litai generate ... --admit --rebuild-after-admit
--allow-host-execution`.

- One project lifecycle lock is held across generation, admission and the
  continuation. Ordinary `generate` and `generate --admit` are unchanged.
- The members that `StandardSourceAdmissionService.admit` returned in this
  command, with the producer candidates' request identities, form an in-memory
  `StandardAdmittedSourceHandoff`. That control flow is the provenance. The
  request identity is checked only as correspondence.
- Pins come from the existing GRAPH-001 projections over the current reviewed
  authority inventory, joined to the locked execution nodes by authoring
  revision and canonical coordinate. Several participants also form one
  full-participant composition through the existing helper. Missing, ambiguous
  or mismatched mappings are refused.
- One `AdmissionEvent` exists per producer-returned member. The existing
  `PinDispatchService.schedule` runs with fresh in-memory stores and no trust,
  so every scheduled owned pipeline runs. The schedule drives the existing
  invalidation consumer: nothing is regenerated, and every execution node is
  rebuilt and retested once because native coverage is Unknown.
- The continuation is one ordinary accepted-source Standard rebuild. It
  re-validates the catalog after preparation, restores exactly the entries this
  command published, and requires each restored membership to equal the
  handed-off member. Restored, selected or older members never become events.

### Repository-sourced SDK dependencies

When the locked Component has repository sources, `generate` acquires their
native SDKs once, before generation, through the existing
`NativeSdkProjectAcquisition`, recipe, security, revocation and authorization
owners (the same setup as `litai rebuild`). It requires `--allow-host-execution`,
the unchanged project-pinned Standard driver and current reviewed project
authority before the SDK acquisition fetches its source or builds. (Reading
locked authority already re-resolves the source lock, fetching the locked
commit into a temporary checkout without building; that existing
lock-currency check precedes every SDK decision.) Planning and the shared
read-only generation adapter never acquire SDKs; a lock without repository
sources needs no acknowledgement.

Under `--rebuild-after-admit` the producer's acquisition borrows the command's
validated original lifecycle-lock owner. The original live SDK inputs, which
bind the source admission, runtime observation and build result of that one
build, are carried in memory through generation, admission and the
continuation. The continuation never builds an SDK: under its own validated
borrow it re-checks the original inputs against its independently read locked
snapshot (Component lock, targets, selected recipes and the toolchains each
build was planned with) and refuses missing or changed inputs.

An SDK consumer's execute command binds a manifest that exists only inside one
authorized, scoped SDK execution. Its lifecycle, packaged executions and
independent acceptance run in that scope; the Standard rebuild result therefore
claims no durable `execution_command` for such a root. It reports the locked
EXECUTE template instead.

`litai build` of such a root acquires the SDKs once under one build lock (with
`--allow-host-execution`), records the existing authored SDK completion packet
from those live inputs, and plans and rebuilds with the same inputs. A root whose
EXECUTE binds scoped SDK inputs exports the completion identity and size,
consumer, target, command template and bound tool (including the tool's stable
executable locator); a root with an ordinary durable command keeps that command
plus the completion reference (a later run reopens it only to replan); a library
root keeps the library export. `litai run` of either executable form requires
the operator's current revocations
(`--sdk-revocations`), replays the recorded lock without fetching or building,
reopens the completion against current authority, tools and revocations, and,
for a scoped product, re-derives the command and tool from current locked
authority and runs in a fresh SDK scope under a new short-lived grant. No temporary path, live owner or
grant is persisted. An SDK command scope's postcheck failure never replaces the
command's own failure; it is attached as secondary evidence and still refuses an
otherwise successful command.

The result keeps `source_admissions` and adds `admission_dispatch` and
`admitted_rebuild`, the unchanged Standard rebuild result. A failed
continuation exits nonzero; its message names the already published admissions.

## Consequences

No new durable receipt, evidence kind, pin kind, authorization schema or
transaction ledger is introduced. The test pin pipeline does not authorize
skipping any native build step. S4 trust, signed producers and consumers,
identity migration, platform, installed and live-model qualification, and all
nine TEST-CACHE-001 rows remain required.

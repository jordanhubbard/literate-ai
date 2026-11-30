# ADR 0078: Inactive development evidence for the bound roadmap unit

- Status: Proposed, built inactive under the independent TEST-CACHE-001 design
  review (slice S4c); grants no signing activation, reuse, SKIP or acceptance
- Date: 2026-11-29
- Decision owners: directing user and literate-ai maintainers
- Roadmap: TEST-CACHE-001 in `docs/roadmap/active-work.md`
- Governance: [ADR 0006](0006-significant-feature-request-governance.md)

## Context

[ADR 0077](0077-standalone-semantic-unit-execution.md) runs the roadmap
semantic unit fresh only. Reusing a passed run needs four owners that did not
exist: an opt-in local configuration and key, signed same-operator evidence for
the exact run, a publication point that never exposes an incomplete chain, and a
consumer that checks trust at every use. The bound unit execution itself (S4a)
and the closure of the native-input residuals (S4d) are separate slices.

## Decision

`adapters/development_evidence.py` owns a producer and a consumer for this one
unit, both inactive:

- **Residual gate.** Publication and SKIP require an empty residual gate. The
  production gate always contains `transient-loader-activity-between-snapshots`
  and `unmapped-native-file-reads`, which stay open until a reviewed native-input
  argument or same-execution mediation closes them. Production therefore runs
  fresh, reads no configuration and writes nothing. A second, independent gate
  names `development-key-purpose-isolation-unproven` unless the held key file
  is a validated purpose-bound document, so an S4d closure alone cannot enable
  reuse with an unvalidated key. No production code passes another native gate;
  tests inject both gates explicitly.
- **Key document.** The key is `literate-ai/development-evidence-key@1`: a
  closed, bounded, canonical document with the exact purpose, a `created_by`
  command and version declaration, and lowercase-hex public and private keys
  whose correspondence is checked. Raw seeds are refused, and the unchanged
  raw-key owners (`Ed25519EvidenceSigner`, the worker-telemetry 32-byte key read)
  refuse the document. This separates key files against direct reuse under the
  trusted same-operator model. `created_by` is a declaration, not proof of
  disjoint origin or global uniqueness; a hand-wrapped existing seed is outside
  the model. The held release-key exclusion and the declared telemetry-scope
  comparisons stay as defence in depth; the scopes are not a complete
  inventory.
- **Configuration.** `development-evidence.json` under the user configuration
  root is opt-in and purpose-scoped. Absent, disabled or not naming the project
  means fresh. Nothing is created or activated. Inputs pass the shared
  private-input guard and are held as exact bytes. The one signer is scoped to
  this consumer contract and runtime target and must differ from every release
  receipt signer. The release-evidence owner captures the release placement,
  policy and trust bytes, or their absences, and that closure is held too.
  Telemetry isolation is narrower: no host inventory of worker-telemetry
  configurations exists, so only the declared telemetry scopes are refused and
  held. An undeclared telemetry configuration reusing the key is a stated
  residual.
- **Producer.** It signs one `DerivationRun` (subject R, inputs B, M and S,
  journal J) and a locator for each object, with `retained_until` as the
  producer's signed promise. It verifies the complete retained graph over a
  staging store, leaves the observation pass and rechecks before writing. It
  commits the CAS objects, stages and fsyncs the index entry and reads
  everything back. Only then does it sample the clock, recheck held trust and
  retention, check the deadline and perform one `os.replace`. Nothing effectful
  follows. Orphans are allowed; superseded chains are never deleted.
- **Consumer.** One session per decision collects the runtime observation and
  derives the pin before dispatch. `lookup` does every effectful read, the
  second runtime check and graph verification. `require_current` repeats the
  owned local checks and the pure recheck at a fresh time, then returns.
  Expected failures become `PinDispatchError`; programming errors propagate.
  Each decision uses fresh, empty markers and clears progress on a miss, so a
  miss always runs the whole unit. Generic resume semantics are unchanged.
- **One operation deadline.** A decision and its fresh fallback share one
  monotonic deadline and start time; the policy may only tighten it. Once it
  has expired no unit, probe or signing starts, and the result is Unknown.
- **Pure recheck.** `recheck_retained_evidence_graph` requires the exact checked
  plan, references, claims and policy, and reruns the shared run, edge and
  retention rules over held bytes with no I/O or callbacks. A state that rolls
  back from the last checked one is refused (start 100, verification 150,
  final 140 fails).

## Consequences

- Nothing here activates signing, reuse or SKIP, closes a native residual,
  completes a TEST-CACHE-001 row or satisfies release, package or
  `CurrentEvidenceMap` acceptance.
- The host wall clock is trusted across processes, as in release evidence
  verification. Retrieval is observed availability, not a retention guarantee.
- The S4a/S4c bridge (`adapters/roadmap_unit_bridge.py`) supplies the real
  observers, still inactive. S4c opens its pass through
  `outer_observation_pass`, whose token names that exact frame, process,
  thread and original issuance. An internal S4a entry runs the same bound
  execution and entry checks, accepting only that frame instead of refusing
  every pass, under the operation's one deadline object. Its documents are the
  live S4a objects. `require_current` makes owned local checks only and
  recomputes the issued documents; `recheck_subject` probes the runtime once
  and must match. A forked child, another thread, a copy or a retired token is
  refused, and retirement releases every held resource exactly once. With no
  observed outcome the caller falls back to the existing fresh runner on the
  same expiry. The doubles remain only for labelled isolation tests.
- Custody and cleanup. The runtime recheck accepts only the observation's
  own deadline object and checks its original remaining budget before and
  after the probe. Held state is released only by the process that created
  it, on every unwind path, so a child forked without exec never removes the
  parent's working directory. A cleanup failure never masks the primary
  error (it is attached as a note); after a decided outcome it is reported as
  `cleanup` and never turns a publication into "not published".
- The bound pin also folds the S and M documents, the runtime target and the
  native residual policy. The target is not yet the S4b supported-runtime
  entry, and the consumer still executes the unit to derive the pin, so the
  measured saving is about zero and is no row 9 evidence.

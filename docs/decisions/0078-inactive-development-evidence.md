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

### S4d items 4–6 (inactive)

- **Key-purpose isolation.** A key document yields only a
  `PurposeBoundDevelopmentSigner`, bound at load time to the configuration's
  `literate-ai-local-dev:` repository, consumer contract, runtime target and
  development store id. It signs only canonical statements whose predicate is
  a passed `DerivationRun` in exactly that scope, or an `EvidenceLocator` for
  that store. Any other payload type, predicate (`PlatformRun`,
  `EvidenceMatrix`), repository (a release repository included), workflow,
  target, store or status is refused before a signature is computed. The
  production key-purpose gate now also requires the producer's signer to be
  that signer for its own scope, and the consumer to hold none. A same-user
  process that reads the key file itself stays outside the same-operator
  model.
- **Native residual coupling.** The production residual gate names
  `native-residual-policy-mismatch` unless the S4c native constant equals the
  reviewed contract's required-open set minus its closed set, and those are
  disjoint.
- **Per-subject native closure (D61).** The two native residuals leave the
  gate only for one mediated subject, through a `MediatedSubjectClosure` on
  its documents. Only two owners issue one:
  - the zero-child consumer, after rebuilding P, M, R and B and binding S;
  - a mediated producer, after its authority verifies the child's live
    witness for exactly S's `subject_observation`. The bridge
    (`roadmap_unit_bridge`) issues this for every mediated observation, and
    attaches none when the witness is not live.
  The gate re-derives the closure from the documents:
  - the S bytes' identity;
  - a mediation section carrying the closure's projection and the current
    mediation policy identity (which folds the reviewed
    `MEDIATED_SUBJECT_CLOSURES`);
  - the consumer contract rebuilt from that section;
  - S omitting every closed name;
  - exactly the reviewed names.
  A mismatch adds `mediated-subject-closure-invalid`. Unmediated subjects are
  unchanged. `kernel-provided-inputs`, `consumer-subject-not-observed` and the
  key-purpose gate still refuse, so production still runs fresh.
- **Kernel-inputs closure acceptance (D70).** The consumer drops
  `kernel-provided-inputs` ONLY for a valid `kernel_inputs_closure`
  attestation in the signed S. The attestation needs:
  - exact keys;
  - the reviewed schema and residual;
  - a policy equal to the consumer's own P and to the current policy
    identity;
  - P's kernel-inputs and projection identities;
  - a sha256 enforced profile;
  - no unbound kernel input.
  A missing or invalid attestation keeps the residual. Absent S1 names refuse.
- **Profile-scoped consumer-input closure (D71, for review).**
  `contracts/mediated_consumer_closure.py` names, per reviewed profile:
  - the bound inputs;
  - the producer-attested facts;
  - the trusted assumptions, each with its rationale;
  - the actual unbound execution inputs (none for this profile);
  - what is not claimed.
  Every closure and runtime record is folded into the mediated C (and so
  into the pin and the trust scope); the unmediated C is unchanged. The
  production gate holds a reuse barrier (`consumer-subject-not-observed`)
  for every document. It drops the barrier only for a listed profile whose
  per-subject native closure re-derives and whose kernel residual was closed
  through the attestation. Any unbound execution input names
  `consumer-input-unbound:<name>` and keeps RUN. The consumer never executes
  the producer's child: which bounded images and modules executed, and R,
  are the producer's signed attestation, authenticated by the S4c graph.
- **Production selection-hint writer.** When the held configuration names a
  mediated profile, the producer derives the zero-child selection key K from
  its own signed documents (the reviewed profile, T, C rebuilt from S's
  mediation section, the project observation, the unit and startup closures,
  the archive digest and P) through the same construction the consumer uses.
  Any disagreement is Unknown before signing. The hint is staged, read back and
  checked like the index entry, and renamed just before it, so the entry rename
  stays the last effect; a hint without its entry is a consumer miss. The
  writer runs only after an empty residual gate, so production writes nothing.
- **Safe SKIP.** A SKIP additionally requires the residual set held by the final
  currentness tail, evaluated before its last clock sample, to be empty. No
  gate or other callback runs after that tail.
- **Row-9 unit helper (not the row-9 harness).**
  `tests/support/development_evidence_measurement.py` lives outside production
  source, which must never call the owner. It measures the bound unit's cold,
  warm, fresh-unit and production-consumer paths. For each it records:
  - wall time;
  - sub-call intervals of the observer and unit calls (not runner or job
    intervals);
  - unknown time;
  - CPU time;
  - unit executions and duplicates;
  - recorded manual events, with coverage unknown.
  It can read real job intervals from CI job metadata. Still open: a
  full-scope owner that drives the actual fresh-release and PR flow, and
  intervention points wired into the event log. Row-9 acceptance is the
  single combined measurement on the frozen qualification candidate.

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

# TC-R1R3: scoped activation and the C_C TCB proof (TEST-CACHE-001 R1, R3)

Branch `work/test-cache-r136`, on 9d4bf5762. A1/A2 (the source and counter
review of `C_D`/`C_C`) were ACCEPTED at 626662706 (bundle section 8). This
note says exactly what closes R1 and R3, and what proof each remaining
activation step needs. It also describes the scoped in-process TCB proof
that this batch implements (INACTIVE) for A5/A6. It grants nothing. Every
reviewed set, registration and record stays EMPTY in source; no key, signer,
configuration or approval exists. The denied R2 line
(`development_evidence.py:386`) is untouched and is not on this path.

Citations: bundle = `TC-ACTIVATION-REVIEW-BUNDLE.md`; PTD =
`docs/roadmap/pinned-test-dispatch.md` rows :84-98; ADR 0081.

## 1. What closes R1 and R3

Inactive wiring closes neither row. TEST-gate counters do not close them
either, and neither does this batch.

**R1** (PTD :84-86: complete dependency coverage for each reusable pipeline;
unknown means execute). R1 closes only when ALL of these hold:

1. The pipeline inventory (`TC-R13-DESIGN.md` section 2) still holds. Every
   pipeline is either a closed covered unit (`P_R`, `P_D`, `P_C`) or has
   Unknown coverage and always executes. This is already true and controlled.
2. `P_D` and `P_C` reuse is reachable in PRODUCTION source. A3, A4, A5 and A6
   (section 4) must have landed as reviewed commits, with A7's operator
   configuration in place. A SKIP then needs no TEST override: no patched
   registry, profile, approval or gate.
3. A9: a production run under that legitimate operator configuration repeats
   the accepted counter table (bundle section 3) with the REAL gates. That
   table covers runtime-read inputs, toolchain and target flips, and contract
   or policy bytes. Each listed input invalidates exactly its participants
   plus `C_C`; an input outside every closure reuses.
4. The frozen-candidate qualification and an independent review of that run.

**R3** (PTD :89-91: native, Standard lifecycle and CI adoption where it adds
value). R3 closes only when ALL of these hold:

1. The Standard lifecycle adoption (`documentation-review` and
   `project validate`, built at 8d57a1c3d) is observed composing for a
   `development` purpose. That needs a REVIEWED profile (A4) and a configured
   one (A7), observed under A9.
2. The reviewed dispositions stand. CI adopts in `release-fresh` only; native
   builds and tests are not wrapped (`TC-R13-DESIGN.md` section 4).
3. R9 measures the benefit. No saving is claimed before that.

Neither row needs A8 (R2). A8 remains R2's own external blocker.

## 2. The `C_C` residual gate today, and why the constants stay

For a `C_C` document, `production_residual_gate` returns:

- the kept `composition-participant-residual`;
- the two universal native residuals (`NATIVE_RESIDUALS_PENDING_REVIEW`);
- `consumer-subject-not-observed`;
- `native-residual-policy-mismatch` as well, after any policy drift.

The key-purpose gate is a SEPARATE gate. It already returns EMPTY for a held,
validated, purpose-bound configuration whose signer is scoped to exactly its
repository, workflow, target and store. It needs no source change, only A7.

Blanking a universal constant would open those residuals for every subject,
not just `C_C`. Codex rejected that. The participants left their gates
through reviewed PER-SUBJECT closures: D61 (`_closure_valid`), D71 (the
consumer-input closures) and the documentation closure.

`C_C` gets the same treatment: a per-subject closure, scoped to one live
in-process composition. The constants stay byte-identical.

## 3. The scoped in-process TCB proof (implemented, INACTIVE)

The proof is `adapters/documentation_composition_gate.py`
(`composition_gate_closure`). `production_residual_gate` subtracts its result
(`_composition_gate_closed`), and nothing else. That module returns None
before any read unless `REVIEWED_GATE_CLOSURES` is non-empty, which it is not
in source.

The production gate consults the module only if it is already loaded. The
composed runner loads it, so no participant path gains an import or any
other I/O.

When a record exists, the closure closes exactly
`COMPOSITION_GATE_CLOSABLE_RESIDUALS`. That is a literal in the approval
module, so a residual added to any constant later stays open for `C_C`. It
closes them ONLY when every condition below holds.

**Subject scope.**

- The consumer contract is exactly `C_C`.
- The target is exactly the in-process `composition_target_identity()`.
- The open residuals are exactly `{composition-participant-residual}`.
- There is no mediated subject.
- The run module's `CompositionGateProof` is present. It is set ONLY around
  `P_C`'s own decision and producer calls in `_publish_composition`.

**Live record.**

- The operation's live `OperationResourceScope` admits the proof's EXACT
  composition record, by identity, with its recorded facts, while the scope is
  live and its derived pins match.
- The composition is a PASS with no failing participant.

**Re-derivation.**

- S equals `composition_subject_bytes(record)`.
- The pin re-derives with `pin_closure_identity` from `C_C` and the record's
  participant pins.

**Participant admission** (closes `composition-participant-residual`). Each
participant pin of the record is the pin the owner ADMITTED in this same
operation under its production gates:

- a SKIP, whose trusted tail held EMPTY residual and key-purpose gates; or
- a publication, where both gates were empty before signing.

`_Progress.admitted` is written at exactly those two points, and nowhere else.

**TCB proof** (closes the two native residuals). `C_C` launches no child, no
loader and makes no native read. Its only code is the three TCB modules.

- The digests of their CURRENT bytes are read and charged to the ledger
  (composition, decision or prepublication).
- Those digests must equal M, the document's manifests.
- They must also equal the rows of the A5 artifact named by an A6 record.
- That A5 artifact must be in `REVIEWED_TCB_APPROVALS`.
- `composition_contract_approved` must also accept.

**Consumer subject** (closes `consumer-subject-not-observed`). The consumer
observed its subject in this operation: S re-derives from the live scope's own
record.

**Never closed:**

- the key-purpose residual;
- `native-residual-policy-mismatch`;
- `mediated-subject-closure-invalid`;
- any other residual the document carries;
- any residual added to a universal constant later.

A FAIL, a closed or foreign scope, a copied record, an unadmitted or different
participant pin, a changed S, pin, M, target or contract, a stale or
unreviewed approval, an unreviewed profile, a non-canonical record and an
unloaded module each keep every residual. There is a control for each.

**Stated limits, for the reviewer to accept or reject:**

- The proof binds the TCB files' current bytes, not the in-memory code. A file
  replaced after import is caught at the next digest, but not inside one call;
  the existing `composition_contract_approved` has the same limit.
- The interpreter and the stdlib calls that `C_C` makes in process belong to
  the evidence owner's own trust base. That same process verifies the
  signatures. They are not `C_C` inputs.
- The proof holds per operation. Reuse in a later operation depends on that
  operation's own admitted participants.

**Records** (`contracts/documentation_composition_approval.py`, outside the
TCB, both EMPTY):

- A5: `REVIEWED_TCB_APPROVALS`. The existing approval artifact over the FINAL
  TCB bytes.
- A6: `REVIEWED_GATE_CLOSURES`. A canonical artifact with:
  - schema `literate-ai/documentation-composition-gate-closure@1`;
  - the `C_C` contract and the in-process target;
  - `approval`, the sha256 of one A5 artifact's exact bytes;
  - `closes`, which must equal the closable literal;
  - a non-empty `provenance.review`.

**Reviewer tooling.** It returns bytes and writes nothing into the repository:

- `python -m literate_ai.adapters.documentation_composition_gate tcb-approval --review <record>`
- `... verify-tcb-approval <file>`
- `... gate-closure --approval <A5 file> --review <record>`
- `... verify-gate-closure <file> [--approval <A5 file>]`

The verifiers report each failure by reason. `verify-tcb-approval` agrees with
`composition_contract_approved` on every mutation (controlled).

## 4. Remaining activation steps and the proof each needs

Order matters. A4 edits `contracts/documentation_composition.py`, which is a
`C_C` TCB module. A5 must therefore be generated AFTER A4, over the bytes as
they stand then. A6 names A5's identity. Any later TCB byte change makes the
A5 artifact stale, and A6 with it: both verifiers re-read the current bytes.

| # | Step | Who | Proof required | State after this batch |
|---|---|---|---|---|
| A3 | Register `DOCUMENTATION_PIN_SHAPE`, `COMPOSITION_PIN_SHAPE` in `REGISTERED_PIN_SHAPES` (a separate line, NOT `:386`) | maintainer commit | A1 acceptance (done); this batch accepted; the source-state controls updated to expect three shapes; driver re-pin | READY for the maintainer once Codex accepts this batch |
| A4 | Add `documentation-authority@1` to `REVIEWED_COMPOSITION_PROFILES` | maintainer commit | A1 acceptance; the route controls (`test_tc_r13_validate_adoption`) updated; NEW bundle section 1 TCB digests recomputed; driver re-pin | READY for the maintainer after A3 |
| A5 | Append the `C_C` TCB approval artifact | reviewer produces it with `tcb-approval` at the post-A4 candidate; maintainer commits it | `verify-tcb-approval` ok at that commit; the review record names the three digests; `composition_contract_approved()` true there | tooling READY; act blocked on A4 |
| A6 | Append the scoped gate-closure record naming A5's identity | reviewer decides on section 3 and produces it with `gate-closure`; maintainer commits it | `verify-gate-closure` ok against the reviewed approvals; this batch's focused controls and end-to-end control pass with the records now from source; constants unchanged; key-purpose gate untouched | decision READY for the reviewer; commit blocked on A5 |
| A7 | Create the ADR 0078 purpose-bound development key and the trust policy per contract (`C_R`, `C_D`, `C_C`); write `development-evidence.json` with `composition_profile` | OPERATOR only | `production_key_purpose_gate` empty for that configuration, with no source change | BLOCKED on the operator; K0 unrelated |
| A8 | R2 `development_evidence.py:386` | USER | — | BLOCKED (denied); not on the R1/R3 path |
| A9 | Production run and counter table with real gates; R9 measurement | qualification owner | section 1 | BLOCKED on A3 to A7 |

Each A3 to A6 commit changes source under the driver's TCB. The coordinator
re-pins after an independent drift review; the author never re-pins.

## 5. This batch (implementation and controls)

- `contracts/documentation_composition_approval.py`: adds
  `GATE_CLOSURE_SCHEMA`, `COMPOSITION_GATE_CLOSABLE_RESIDUALS`,
  `REVIEWED_GATE_CLOSURES = ()`, `approval_identity` and
  `gate_closure_artifact_bytes`. It is outside the TCB, so the TCB digests are
  unchanged.
- `adapters/documentation_composition_gate.py` (new): the generators,
  verifiers and CLI, and `composition_gate_closure`.
- `adapters/documentation_authority_run.py`:
  - `_Progress.admitted`, written at the four SKIP and publication points;
  - `CompositionGateProof` and the ContextVar around `P_C`'s decision and
    producer;
  - `composition_subject_bytes` and `composition_documents`, which factor out
    the same S and documents;
  - a load-time import of the gate module.
- `adapters/development_evidence.py`: `_composition_gate_closed`, and ONE
  subtraction at the tail of `production_residual_gate`. It is below the
  denied line; line 386 and the R2 guard are byte-identical.
- `tests/critical/test_tc_r1r3_scoped_gate.py`: 9 controls, run as two cells.
  - Eight focused controls cover:
    - the artifact tools and their agreement with the TCB check;
    - the CLI;
    - the source state;
    - no reads without records;
    - exact scoped closure;
    - every scope violation;
    - FAIL and closed scope.
  - ONE end-to-end control runs the real composed route with the REAL residual
    AND key-purpose gates. Only the TEST stand-ins for A3, A4, A5 and A6 are
    patched inside the test, plus the fixed public TEST seed. With A5 only,
    `P_C` runs and is not published. Adding A6 publishes `P_C`, and the warm
    run then reuses all three. Withdrawing A6 means `P_C` is never reused.

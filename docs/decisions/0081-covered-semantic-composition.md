# ADR 0081: Covered semantic composition for project documentation

- Status: Proposed for independent design review (TEST-CACHE-001 row 2). It
  is design only. It grants no reuse, SKIP, signing activation, key, trust or
  acceptance. It closes no row.
- Date: 2026-12-01
- Decision owners: directing user and literate-ai maintainers
- Roadmap: TEST-CACHE-001 row 2 in
  [pinned test dispatch](../roadmap/pinned-test-dispatch.md). All nine rows and
  the full release scope remain open.
- Governance: [ADR 0006](0006-significant-feature-request-governance.md)
- Related: [ADR 0077](0077-standalone-semantic-unit-execution.md),
  [ADR 0078](0078-inactive-development-evidence.md),
  [ADR 0079](0079-native-input-mediation.md),
  [ADR 0080](0080-admitted-source-continuation.md)

## Context

Row 2 requires composed pipelines that bind every participant. A changed
participant must invalidate reuse without opening unrelated siblings. Today
only contract-level evidence exists:

- `tests/critical/test_pinned_test_dispatch.py`
  `test_participant_change_reruns_composition_not_unrelated_siblings` uses a
  trusted in-memory service and a recording opener.
- The admitted-source continuation (ADR 0080) is the only real caller of
  `pin_from_composition`. It uses fresh stores and no trust, so it rebuilds
  every node. Its native build and test coverage is Unknown, so it can never
  reuse. That stays true; this ADR does not change it.

A composition can reuse only when every participant has covered inputs. The
only covered participant is the bound roadmap-dependency unit (ADR 0077 to
0079). Its reuse is opt-in and blocked by residuals.

### Existing-instance compositions considered and rejected

The preferred design composes several instances of the approved roadmap unit.
No real, normal workflow runs several instances:

- **Labs.** `labs/*/project` are archived 1.3.1 examples. No normal gate
  validates their roadmaps.
- **Adopted host and contained namespaces.** The canonical gate validates only
  the selected `litai/` namespace. A host-namespace instance would apply a root
  release policy that no canonical gate applies, so it would invent a check.
- **Registered native child projects.** They are source-free and have no
  roadmaps.
- **Roadmap unit plus the Mermaid render (`make documentation-check`).** The
  render is native, so its coverage is Unknown and it always runs. That
  composition could never be reused. It would only repeat row 1's safety rule.

### The real multi-participant workflow

Project validation's documentation step (`_documentation_catalog` in
`adapters/project_validation.py`) already composes two semantic checks over one
`PinnedInputClosure`:

1. `require_project_roadmap_acyclic(root, captured, framework_directory=...)`;
2. `validate_documentation_graph(...)` over every documentation-root file and
   the agent skill;

and then `closure.require_unchanged()`. Every `validate_project` caller runs
this step. Those callers include `litai project documentation-review`, which is
`make documentation-review` (a `release-check` preflight that also runs in
ordinary PR cycles), and many lifecycle commands. On sparky (Python 3.15.2,
this repository: 243 documents, 143 assets) the step takes about 2.1 s. The
graph check alone takes about 1.7 s, and the cost recurs on every invocation.

## Decision

Compose the two checks as independently covered participants. Use the
existing dispatch and evidence owners. Use one real, opt-in caller.

### Caller and user benefit

- **Caller.** `litai project documentation-review` reaches
  `_documentation_catalog` through an explicit route argument. Every other
  `validate_project` caller keeps the canonical in-process step unchanged. The
  route is engaged only when the operator-private
  `development-evidence.json` names the reviewed composition profile
  `documentation-authority@1`. It is read through the existing bootstrap
  reader, as `row9_roadmap_subgate.routing_hint` does. Absent, disabled or
  unreviewed configuration means canonical.
- **Never in release qualification.** Under `release-check`, a release-evidence
  run or CI (which has no TEST profile), the route is refused and the step runs
  canonically. A release pass stays fresh and complete.
- **Benefit.** When the documentation, its roadmap inputs and the agent skill
  have not changed (most code-only PR cycles), the step reuses current trusted
  evidence for both participants and for the composition. When only ordinary
  documents change, only the documentation participant and the composition
  run. The saving is bounded by the step cost above. No saving is claimed until
  row 9 measures it.

### Participants and dependency edges

| Pin | What it is | Pipeline |
|---|---|---|
| `P_R` | The existing bound roadmap unit (ADR 0077 S4a, ADR 0079 S4d-2b). Approved bytes and documents are unchanged. | `roadmap-dependencies` |
| `P_D` | NEW bound documentation-graph unit (see below). | `documentation-graph` |
| `P_C` | `pin_from_composition` over `{P_R, P_D}`. Its coordinate embeds the reviewed composition contract identity. | `documentation-authority` |

The only edges are `P_C -> P_R` and `P_C -> P_D`. There is no edge between
`P_R` and `P_D`. Coordinates that both participants read are inputs of both,
not an edge. Changing such a coordinate changes both pins, so both run.

| Input | `P_R` | `P_D` |
|---|---|---|
| Release policy (`literate.release.json` in the framework namespace) | read | read only if it lies under a documentation root |
| Goal manifest and selected queue(s) | read | read (as documentation files) |
| Every other documentation-root file, and each root's listing | no | read |
| Agent skill (`SKILL.md`) | no | read |
| Project-definition facts | `framework_directory` | roots, agent skill, documentation limits, `framework_directory` |
| Unit bytes, bootstrap, runtime target, mediation policy, consumer profile | its own | its own |

`P_C` reads no project bytes. Its inputs are the two participant pins, their
binding identities and the digests of the shared coordinates in each
participant's M manifest.

### The new documentation-graph unit

A new unit needs its own exact contract (ADR 0077 rules). Nothing qualifies
automatically.

- **Reviewed bytes.** The pure graph rules move into an extension-free module.
  Canonical `documentation.py` delegates to that module, so the canonical gate
  and the unit run the same bytes. A restricted Linux form,
  `application/documentation_unit.py`, uses POSIX string path checks instead of
  `Path` and `PurePosixPath`. `contracts/documentation_unit.py` names the
  approved digests, the bootstrap, the flags, the environment, the pass-path
  APIs and what is not claimed.
- **No extension modules.** On sparky's 3.15.2 runtime, `hashlib` needs the
  `_sha2` extension, and `html`, `urllib.parse` and `dataclasses` pull in the
  `math` extension (`_json` is optional). The unit therefore computes no digest
  and avoids those imports, using reviewed string forms in their place. It
  returns the entry point, the reachable documents, the links and the asset
  paths. The parent attaches each asset identity from bytes it already pinned.
  Parity tests require the canonical return value, codes and messages exactly.
  Any input the unit cannot reproduce is Unknown.
- **Read port.** The port serves `read(relative)` and `list(relative_dir)`. The
  parent serves both from held custody: pinned regular files, pinned `ENOENT`
  absences, and pinned directory listings. A listing is the sorted names and
  kinds of one directory, rechecked at close. Listing custody is new: today
  `documentation_files` enumerates with `rglob` and does not pin, so an added
  file is not seen by `require_unchanged`. A symbolic link, a non-regular entry,
  a limit breach or any change before close is Unknown.
- **Execution.** It is fresh-only, then bound and mediated, through the same
  owners as the roadmap unit, generalized by contract. Those owners are
  `PythonToolchain.observed_execution`, `native_mediation`, the sealed startup
  archive, stdlib serving and `MediatedInputObserver`. Generalizing them must
  not copy code. It must not change the roadmap unit's approved bytes or
  identities. A new reviewed consumer profile (D71 form) names the documentation
  unit's bound inputs, attested facts, trusted assumptions and its unbound
  execution inputs. It must list no unbound execution input, or the unit keeps
  RUN.

### Dispatch through the existing owners

`development_evidence.py` gains one composed decision and run operation. It
runs inside the existing non-reentrant `_exclusive` scope:

1. **Decide each participant.** Decide `P_R`, then `P_D`, each through the
   existing `_ConsumptionSession` path, with its own outer observation pass,
   closed before the next. Each derives its pin by zero-child selection (S4d-3b)
   before dispatch. Each uses `PinDispatchService.evaluate` with fresh markers.
   A participant without current trusted evidence is RUN, never a partial
   resume.
2. **Run changed participants.** Each changed participant runs through the
   existing `produce_development_evidence`, generalized by contract. Only a PASS
   is signed and published. A FAIL or Unknown is never published.
3. **Decide the composition.** `P_C` is derived from the participant pins this
   operation derived. It is never read from stored evidence. It is consulted
   through `PinDispatchService.evaluate` with a composition session. That
   session trusts stored composition evidence only when:
   - the evidence's graph verifies and is current; and
   - the participant bindings it names equal the bindings this operation just
     trusted (SKIP) or published (RUN).
   On a miss, the composition step runs in process. It requires both
   participants to be PASS and current, and the shared-coordinate digests in
   their M manifests to be equal. Its evidence is published last.
4. **Close.** A closing recheck repeats every participant's held closure and
   owned local checks after the composition decision and before the step
   reports.

Results follow the row 9 verdict contract (`row9_roadmap_subgate`):

- a FAIL observed by a participant unit is the verdict and is never replaced;
- every other non-verdict is a diagnostic;
- the canonical step runs only at the reviewed unsupported boundary;
- the canonical step runs under the original remaining deadline.

### One shared deadline

The caller creates one `DevelopmentEvidenceDeadline` at route entry. Every phase
shares it, and policy may only tighten it:

- both participant decisions;
- every fresh unit run;
- the composition decision and run;
- the closing recheck;
- the canonical fallback.

After expiry nothing starts. The result is Unknown, and the command refuses
with a distinct code. It never passes.

### Trusted receipt provenance and currentness

- **Participants.** The ADR 0078 chain is unchanged:
  - one signed `DerivationRun` and locators per unit;
  - the purpose-bound development signer for the producer, and no signer for
    the consumer;
  - `verify_retained_evidence_graph` at lookup;
  - `recheck_retained_evidence_graph` at a fresh clock sample in
    `require_current`;
  - validity, retention and revocation are checked at every use;
  - the single index rename is the commit point.
- **Composition.** The composition is a separate `DerivationRun` under its own
  consumer contract `C_C`. Its subject is the composition receipt for `P_C`. Its
  inputs are the participant binding documents, by digest. The purpose-bound
  signer must explicitly allow `C_C` and `C_D` in its scope. That is a reviewed
  scope extension, not a new key.
- **Trust root.** K0 is untouched. The trust root is the operator-private ADR 0078
  development-evidence key. Only the operator creates it, never an agent. Test
  trust (the measurement key) only labels test behaviour. It never activates
  production and never accepts row 2 or the release.

### Residual barriers (all kept)

The per-participant production gates are unchanged:

- the native residuals, closed only by a per-subject mediated closure;
- `kernel-provided-inputs`, closed only by attestation;
- `consumer-subject-not-observed`, closed only by a reviewed profile;
- `native-residual-policy-mismatch`;
- the key-purpose gate.

The composition gate adds:

- `composition-participant-residual`, when any participant gate result is
  nonempty;
- `composition-participant-not-current`, when a participant was not decided or
  published in this operation;
- `composition-snapshot-mismatch`, when the shared-coordinate digests differ.

A composition SKIP needs every tail residual set to be empty, as ADR 0078's
safe SKIP rule requires. Mediation is Linux aarch64 only. Every other platform
is canonical. No participant with Unknown coverage can ever join a SKIP-able
composition.

### Mutation and compensation

- **Changes during the operation.** Each participant holds its closure and
  rechecks it when its pass closes. The composition checks shared coordinates
  across participants. The closing recheck covers changes after the decision.
  Each producer repeats its own checks before its rename. Any change makes the
  operation Unknown, and evidence for changed inputs is never published.
- **Interrupted writes.** Publication uses the existing CAS store, a staged and
  fsynced index entry and one final `os.replace`. Participants publish first and
  the composition last. If the composition publication is lost, the next run
  sees a composition miss: the composition runs and both participants are
  reused. Orphan objects are allowed.
- **Compensation.** No rollback is needed. Every published object is
  independently true for its exact pin. The composition is never published
  before both participant outcomes are current. Nothing deletes superseded
  chains. Staging and held resources are released on every unwind path, by the
  process that created them.
- **Concurrent consumers.** `_exclusive` is per process. Across processes,
  publication is atomic and idempotent per pin, so two producers publish
  equivalent true evidence and the last rename wins. A consumer never
  observes a partial chain.

### No-unrelated-open counter

The test seams record four kinds of event for each pin:

- `execution_open`: `PinInputOpener.open` on a RUN;
- `unit_launch`: a fresh mediated child;
- `producer_sign`: a signature;
- `selection_read`: a zero-child currentness read.

The counter runs through the real caller route, under labelled test trust:

| Change | Opened, launched or signed | Never opened, launched or signed |
|---|---|---|
| none (warm) | nothing | `P_R`, `P_D`, `P_C` |
| release policy outside the documentation roots | `P_R`, `P_C` | `P_D` |
| an ordinary document, a listing or `SKILL.md` | `P_D`, `P_C` | `P_R` |
| a shared queue or manifest | `P_R`, `P_D`, `P_C` | none |
| one unit's approved bytes, profile or runtime | that unit, `P_C` | the other unit |
| the composition contract only | `P_C` | `P_R`, `P_D` |

In every case, `selection_read` events for a participant name only that
participant's own declared coordinates, each read once. The composition has no
`selection_read`.

Further controls:

- **Changes during a run:**
  - a shared coordinate changed between the two participant decisions
    (snapshot mismatch: Unknown, nothing published);
  - a file added during a run (listing changed: Unknown);
  - a change after the composition decision and before reporting.
- **Evidence and trust:**
  - participant evidence published but composition evidence lost;
  - stored composition evidence that names a stale participant binding;
  - expired, revoked or untrusted evidence (RUN).
- **Outcomes, limits and routing:**
  - deadline expiry in each phase;
  - a participant FAIL (verdict, nothing published);
  - re-entrant use;
  - the release-path refusal.

## Consequences

Implementation follows review, in slices:

1. Extract the extension-free graph core and prove canonical parity.
2. Add the documentation unit contract, the read port with listing custody,
   and fresh-only execution.
3. Generalize the bound, mediated and zero-child owners by contract, and add
   the consumer profile.
4. Add the composed decision and run, the composition gate and composition
   evidence.
5. Add the caller route.
6. Add the counter and the controls.

Each slice re-pins the lifecycle driver and the documentation authority.

Not claimed or still open:

- Labelled test-trust runs label behaviour only.
- Row 2 closes only after these, all on the frozen candidate:
  - a production run with the operator-created key;
  - installed and platform scope (canonical outside Linux aarch64);
  - independent review.
- Row 9 measures any saving.
- The admitted-source continuation still rebuilds every node, and native build
  and test steps stay RUN.
- Rows 1 and 3 still need reuse for other pipelines.

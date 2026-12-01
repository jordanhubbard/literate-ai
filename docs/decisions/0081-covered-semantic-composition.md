# ADR 0081: Covered semantic composition for project documentation

- Status: Proposed, revised after the independent design review of
  2026-12-01 (TEST-CACHE-001 row 2). The direction is accepted for the
  documentation consumer. The graph-core extraction, the read and list port
  and the fresh-only unit are authorized and built (see Implementation
  status). Reuse is NOT approved. This ADR grants no reuse, SKIP, signing
  activation, key, trust or acceptance, and it closes no row.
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
existing dispatch and evidence owners. Use one real, opt-in caller. Reuse
stays unapproved until every revision below is implemented, reviewed against
the exact source, and qualified on the frozen candidate.

### Caller and user benefit

- **Caller.** `litai project documentation-review` reaches
  `_documentation_catalog` through an explicit route argument. Every other
  `validate_project` caller keeps the canonical in-process step unchanged. The
  route engages only when BOTH of these hold:
  - the caller declares the explicit operation purpose `development` (see
    *Fresh release purpose*); and
  - the operator-private `development-evidence.json` names the reviewed
    composition profile `documentation-authority@1`, read through the existing
    bootstrap reader as `row9_roadmap_subgate.routing_hint` does.
  Anything else is canonical.
- **Reused values.** A reused semantic value is the original validated typed
  result, with every participant and the current authority bound. It is never
  a caller-supplied PASS or a cached authority marker. Authority provenance,
  manifest and layout custody, limits, error codes and custom files stay
  unchanged.
- **Benefit.** When the documentation, its roadmap inputs and the agent skill
  have not changed (most code-only PR cycles), both participants and the
  composition could reuse current trusted evidence. No saving is claimed
  until row 9 measures it. This one consumer does not close R1, R3 or the
  release.

### Fresh release purpose

Environment and CI heuristics are not the authority. The authority is an
explicit, typed operation purpose that the caller supplies before any
prerequisite runs:

- **Values.** `LITAI_OPERATION_PURPOSE` is `release-fresh` or `development`.
  Any other non-empty value refuses. Absent means canonical, so the default is
  fresh.
- **Engagement.** A reuse route engages only for `development`. The
  documentation-review command also takes `--purpose`. An explicit
  `--purpose release-fresh` wins over the environment.
- **Make prerequisites.** `release-check` lists `documentation-review` as a
  prerequisite. That prerequisite runs BEFORE the recipe sets its release
  environment, so recipe-only environment misses it. `release-check` therefore
  sets a target-specific exported `LITAI_OPERATION_PURPOSE := release-fresh`.
  Make applies target-specific variables to the target's prerequisites, and
  `export` passes the value to every nested `make` that
  `run_checkpointed_gates.py` starts. A developer shell that exports
  `development` is overridden for the whole release tree.
- **Controls required.** A test must show that an opted-in configuration
  cannot make `release-check`, its prerequisites, its nested gates, or CI
  take a reuse route. It must also show that the direct canonical public
  behaviour is unchanged.

**Audit of the existing roadmap route.** `scripts/check_roadmap_dependencies.py`
is the first recipe line of `documentation-check`. `documentation-check` is in
`RELEASE_GATES` and in `validate-preflight`. Today that script engages the
row-9 route when `routing_hint()` alone is engaged. On a host with a reviewed
profile, a release run could therefore take the development route. That
breaks the same fresh-release obligation. Its failure and deadline rules
already follow the row-9 contract. The route is inert on sparky today, because
`development-evidence.json` is absent there (existence check only). The
required change is narrow: the route must also require purpose `development`.
Its development semantics, failure rules and deadline rules stay exactly as
they are. This is recorded here and is not yet changed, because changing a
reviewed route needs its own exact source review.

### Participants and dependency edges

| Pin | What it is | Pipeline | Consumer contract |
|---|---|---|---|
| `P_R` | The existing bound roadmap unit (ADR 0077 S4a, ADR 0079 S4d-2b). Approved bytes and identities are unchanged. | `roadmap-dependencies` | `C_R` (unchanged) |
| `P_D` | NEW documentation-graph unit (built fresh-only; see below). | `documentation-graph` | `C_D` |
| `P_C` | `pin_from_composition` over `{P_R, P_D}`. Its coordinate embeds the reviewed composition contract identity. | `documentation-authority` | `C_C` |

The only edges are `P_C -> P_R` and `P_C -> P_D`. There is no edge between
`P_R` and `P_D`. A coordinate that both participants read is an input of
both, not an edge. Changing it changes both pins, so both run.

| Input | `P_R` | `P_D` |
|---|---|---|
| Release policy (`literate.release.json` in the framework namespace) | read | read only if it lies under a documentation root |
| Goal manifest and selected queue(s) | read | read (as documentation files) |
| Every other documentation-root file, and each documentation directory's listing | no | read |
| Agent skill (`SKILL.md`) | no | read |
| Link-target metadata (`lstat`/`realpath` of each local link target) | no | observed |
| Project-definition facts | `framework_directory` | roots, agent skill, documentation limits, `framework_directory` |
| Unit bytes, bootstrap, runtime target, mediation policy, consumer profile | its own | its own |

`P_C` reads no project file. That alone does not establish that its inputs
are covered, because it runs in process. `C_C` therefore needs its own
reviewed execution, input and trusted-computing-base contract. Its inputs are
the owner-issued participant outcomes (typed, from this operation) and the
participant binding documents. It never takes raw caller values.

### Every actual I/O is counted

`selection_read` is NOT excluded from the no-unrelated-open claim. Every
actual file open, read, directory listing and metadata observation is
recorded, with its byte count, by participant and phase:

- **Phases.** selection, decision, runtime (unit child and stdlib serving),
  currentness recheck, composition, final recheck and fallback.
- **Kinds.**
  - `open` and `read` (bytes);
  - `list` (entries; through a held descriptor or by pathname);
  - `stat` (metadata only);
  - `catalog` (an identity or trust lookup);
  - `launch` and `sign`.

**The authority and catalog boundary.** A lookup is not a sibling open only
when it reads an already-authoritative, OWNED catalog through its existing
contract, at named coordinates:

- the ADR 0078 evidence index entry for the exact pin;
- the participant's own retained graph objects by CAS digest;
- the held trust and revocation documents.

Each must be named with its exact existing contract and allowed coordinates
before it is counted as `catalog`. Reading another participant's project
inputs is never `catalog`.

**What an unchanged sibling opens.** In the zero-child selection that exists
today, `P_D`'s pin is derived from all of its inputs. So deciding `P_D` opens
or lists every documentation file and directory even when only `P_R`'s
release policy changed. That is a full scan, not proof of no-open. Two
answers are possible:

1. Change the design: derive `P_D`'s currentness from held, owned witnesses,
   such as directory identities and a reviewed per-file stamp catalog. Every
   witness read still counts.
2. Keep it as a stated unmet gap.

Until (1) is designed, reviewed and implemented, the row-2 counter states
this exactly: an unchanged `P_D` performs N listings and M reads in its
selection phase. The no-unrelated-sibling-open requirement is UNMET for the
`P_D` side. Warm zero-child scans carry the same qualification. There is no
hidden full scan and no counter renaming. Isolation of `PinInputOpener`
proves only that seam.

The fresh-only unit already records every observation it makes in its `io`
list (enumerate, list, read, resolve, recheck). Nothing is excluded from that
list.

### The documentation-graph unit (fresh-only; built)

- **One rules owner.** The graph rules moved, unchanged, into
  `application/documentation_graph.py`. That module is extension-free: no
  `hashlib`, `urllib.parse` or `pathlib`. Canonical `documentation.py`
  delegates to it, so the canonical gate and the unit run the same bytes.
  Everything that touches a path, a URL parser or the filesystem is an
  explicit port:
  - `split` (canonical: `urlsplit` plus `unquote`);
  - `resolve` (canonical: the unchanged `Path` link-target logic, now
    `resolve_link_target`).
- **Restricted split.** The unit uses `restricted_split`. It reproduces
  `urlsplit` plus `unquote` exactly for printable ASCII without `%`, `[` or
  `]`, and raises `DocumentationUnitUnsupported` for anything else. An
  unsupported input is Unknown and is never omitted. Parity is tested over a
  corpus and every link destination in this repository.
- **Read port.** The parent pins every document, the asset names and the
  agent skill, and serves them as bytes. It answers each `(source,
  destination)` resolution with the canonical `resolve_link_target`. The child
  first asks for every resolution it will need in one request run, then makes
  one full run.
- **Listing custody.** `PinnedInputClosure.pin_listing` is the one real,
  bounded listing capability. In one operation it:
  - walks from the boundary with no-follow directory opens;
  - keeps the final directory descriptor OPEN (the held capability) and
    records its device and inode;
  - lists the directory through that descriptor without following entries
    (`file`, `directory`, `link`, `other`).

  `require_unchanged` relists through the SAME descriptor, then re-walks the
  pathname to the same identity. So an added, removed, retyped or aliased
  entry, or a replaced or renamed directory, is detected. `fork` and `include`
  refuse a closure with listings, so custody never moves to a copy. `release`
  closes the descriptors, and a later recheck refuses. A closure without
  listings keeps its identity document and instance attributes unchanged.
- **Inventory.** The canonical `documentation_files` walk is still the
  enumeration. The held listings must imply exactly the same inventory, or the
  run is Unknown.
- **Residual: link-target metadata.** Link-target metadata is a pathname
  observation, re-observed at close. It is not held. This is a stated
  residual.
- **Fresh execution.** The runner uses the same owner as the roadmap unit.
  `run_fresh_unit` was generalized by spec, and the roadmap bootstrap bytes,
  contract and identities are unchanged. The child shape is the same: the
  constructed environment, `-S -s -B -P`, every extension module refused, no
  parent package, and the module bytes served from pinned custody.
  `contracts/documentation_unit.py` approves the new core module and the
  bootstrap by digest, and reuses the roadmap unit's approved digests for the
  two shared modules.
- **Observation only.** The outcome is compared with the canonical gate and
  feeds no decision.

### Capability lifetime (one operation)

The draft closed each participant's pass at step 1 but rechecked "its held
closure" at step 4. A closed pass leaves nothing to recheck, and a recapture is
not the original witness. Revised:

- **One owner.** The composed operation owns ONE resource scope, entered
  inside `_exclusive` before the first decision. Each participant's original
  `PinnedInputClosure` is created in that scope, including its held listing
  descriptors and absences. So are the mediated namespace holds. These stay
  open until the final recheck.
- **Non-overlapping passes.** The participant observation passes stay
  non-reentrant and do not overlap. A pass's *observation* ends when it
  closes. The *capabilities* it produced are handed to the operation scope
  without copying: the same objects and the same descriptors. The pass owner
  never re-opens them.
- **Final linearization point.** At the end of the composition tail, before
  the step reports, the operation rechecks in one sequence:
  - both participants' original closures;
  - every shared input;
  - the composition inputs.

  This recheck is the linearization point. The scope then releases every
  capability on every unwind path, by the process that created it.
- **No replacements.** Reopening or recapturing a replacement and calling it
  the original witness is forbidden.

The fresh-only unit implements this lifetime for its own closure: one
creation, held through the runs and the final recheck, and released in a
`finally`.

### Dispatch through the existing owners

`development_evidence.py` gains one composed decision and run operation. It
runs inside the existing non-reentrant `_exclusive` scope and the resource
scope above:

1. **Decide each participant.** Decide `P_R`, then `P_D`, each through the
   existing `_ConsumptionSession` path. Each has its own non-overlapping
   observation pass, and each records all of its I/O. A participant without
   current trusted evidence is RUN, never a partial resume.
2. **Run changed participants.** Each changed participant runs through the
   generalized `produce_development_evidence`. Only a PASS is signed and
   published, under that participant's own consumer contract. A FAIL or
   Unknown is never published.
3. **Decide the composition.** `P_C` is derived from the participant pins this
   operation derived. It is never read from stored evidence. Stored
   composition evidence is trusted only when its graph verifies and is
   current, and the participant bindings it names equal the ones this
   operation trusted or published. On a miss, the in-process composition runs
   under `C_C`. It needs both owner-issued outcomes to be PASS and current, and
   the shared-coordinate digests to be equal.
4. **Linearize and release.** Run the final recheck above, then release.

Results follow the row-9 verdict contract (`row9_roadmap_subgate`):

- a FAIL observed by a participant unit is the verdict and is never replaced;
- every other non-verdict is a diagnostic.

### One shared deadline, no fresh timers

- **One deadline.** The caller creates ONE `DevelopmentEvidenceDeadline` at
  route entry. Every phase shares it, and policy may only tighten it:
  - decisions;
  - unit runs;
  - composition;
  - final recheck;
  - fallback.
- **Expiry.** After expiry nothing starts. The result is a distinct Unknown
  with a nonzero exit, and no fallback starts.
- **Unsupported boundary.** Only at a genuinely unsupported boundary BEFORE
  any unit execution may the canonical fallback run. It then uses only the
  ORIGINAL remaining budget.
- **FAIL.** A unit FAIL is the verdict, with no fallback and no retry.
- **No resets.** There is no fresh timer per participant, no restart and no
  canonical fallback after execution has begun.

The fresh-only runner already honours an enclosing `deadline_monotonic`. On an
expired deadline it returns `deadline_expired` before starting any child.

The documentation observer fixes ONE absolute expiry at entry. The capture,
every child restart, the module, data and resolution rechecks, and the
returned result all share it. Both the observer and `run_fresh_unit` re-check
it before returning any observed result. A terminal child that finishes after
the original expiry is the distinct refusal, never a PASS (this is the
regression for the Codex final-deadline counter). Each fresh wrapper builds
its complete result first, then checks the original expiry LAST, immediately
before returning. That covers the documentation observer (including the
final closure identity), `run_roadmap_unit` (the module recheck and identity)
and `observe_project_roadmap_unit` (the context capture, the data recheck and
the identity). Each wrapper fixes one expiry at entry and passes it on.

### Trust and signer scope

- **Trust domains.** The ADR 0078 development trust is a DISTINCT feature
  trust domain. It is the existing, legitimate, purpose-bound operator
  development configuration. It is not K0, and it never substitutes for K0.
  It never signs or accepts release evidence, and it is never used to bypass
  the rejected K0 operation.
- **Nothing authorized here.** This ADR authorizes no new key creation, no
  configuration activation, no alternate or test signer for acceptance, and
  no automatic key-scope migration.
- **Current host facts.** Existence-only checks on sparky found
  `development-evidence.json` absent and the canonical K0 absent. No contents
  were read and nothing was created.
- **Production evidence.** A production-feature claim needs a legitimate,
  actual operator configuration and its own evidence. Labelled TEST trust
  proves only behaviour.
- **Signer scope.** Prefer separately purpose-bound signer instances for the
  exact reviewed `C_D` and `C_C` identities, each bound to its repository,
  runtime target and store. This is not a global allowlist of arbitrary
  consumers.
  - The old `C_R` identities and documents keep their meaning.
  - Old key documents are never reinterpreted, and raw-key owners are never
    broadened.
  - `PlatformRun`, `EvidenceMatrix` and release contracts stay rejected.
  - Any schema change is explicit and fails closed.
  - It is implemented without activating signing.

### Residual barriers (all kept)

- **Per participant.** The production gates are unchanged:
  - the native residuals;
  - `kernel-provided-inputs`;
  - `consumer-subject-not-observed`;
  - `native-residual-policy-mismatch`;
  - the key-purpose gate.
- **Composition.** It adds:
  - `composition-participant-residual`;
  - `composition-participant-not-current`;
  - `composition-snapshot-mismatch`.
- **SKIP.** A composition SKIP needs every tail residual set to be empty.
- **Platform.** Mediation is Linux aarch64 only. Every other platform is
  canonical.
- **Unknown coverage.** No participant with Unknown coverage ever joins a
  SKIP-able composition.

### Mutation, publication and compensation

- **What "nothing published" means.** Participants publish before the
  composition, so a later mismatch or Unknown can leave valid, independently
  true participant histories. The exact claim is:
  - no mixed or non-current composition is ever accepted or published;
  - only exact-pin participant histories, and orphan objects, may remain.
  
  "Nothing published" was too broad and is withdrawn. No history is deleted to
  force a stronger claim. All-or-nothing semantics would need a real
  transaction, and none is proposed.
- **Mutations by phase.**

  | Mutation lands | Result |
  |---|---|
  | After a participant's publication, before the final recheck | Detected by the recheck. The operation is Unknown, and no composition is published. The participant's evidence stays true for its exact old pin and is never presented as current. |
  | After the composition's publication, before reporting | Detected by the final recheck. The step reports Unknown. The composition object stays true for its exact old pins. The next operation derives new pins and misses. |
  | After reporting | Outside the operation. Exact-pin evidence is never claimed current for later inputs. |

- **Interrupted writes.** These use the existing CAS store, a staged and
  fsynced index entry and one final `os.replace`, with participants first and
  the composition last. A lost composition publication is a composition miss
  on the next run.
- **Cross-process last-rename-wins.** This is acceptable only for verified,
  equivalent exact-pin chains with held trust and currentness. Substitution,
  interruption and concurrent-producer controls must prove it. An assertion of
  idempotence is not evidence.

### Counter and controls (required for reuse)

The counter runs through the real caller route under labelled TEST trust. It
reports every I/O kind above by participant and phase. Its table:

| Change | Runs (launch, sign) | Never launched or signed | Selection I/O (recorded, not excluded) |
|---|---|---|---|
| none (warm) | nothing | `P_R`, `P_D`, `P_C` | both participants' selection reads and listings |
| release policy outside documentation roots | `P_R`, `P_C` | `P_D` | `P_D` selection still lists and reads its inputs (gap above) |
| an ordinary document, a listing or `SKILL.md` | `P_D`, `P_C` | `P_R` | `P_R` reads only its own coordinates |
| a shared queue or manifest | `P_R`, `P_D`, `P_C` | none | all |
| one unit's approved bytes, profile or runtime | that unit, `P_C` | the other unit | all |
| the composition contract only | `P_C` | `P_R`, `P_D` | all |

Further controls:

- **Mutation:**
  - a shared coordinate changed between decisions (`composition-snapshot-mismatch`, no composition);
  - a file added, removed, retyped or aliased during a run (held listing);
  - link-target metadata changed before close;
  - a change after each publication and before reporting.
- **Evidence:**
  - participant evidence published but composition evidence lost;
  - a stale participant binding in stored composition evidence;
  - expired, revoked or untrusted evidence;
  - substitution, interruption and concurrent producers.
- **Purpose:** an opted-in configuration under `release-check`, its
  prerequisites, nested gates and CI must stay canonical, with direct canonical
  behaviour unchanged.
- **Deadline:** expiry in each phase (distinct Unknown, no fallback), and a
  pre-execution unsupported fallback within the original remaining budget.
- **Outcome:** a participant FAIL (verdict, no fallback), and re-entrant use.

## Implementation status

Built in this batch (fresh-only; no reuse):

1. **Core extraction (piece 1).** `application/documentation_graph.py`;
   `documentation.py` delegates to it. Exact parity is checked:
   - by the existing documentation and roadmap suites;
   - by a corpus of 18 failing cases (15 distinct error codes) plus PASS;
   - by the restricted split over every repository destination.
2. **Read and list port with held custody (part of piece 2).**
   `PinnedInputClosure.pin_listing` and `release`.
3. **Fresh-only unit (rest of piece 2).** `contracts/documentation_unit.py`,
   `adapters/documentation_unit.py` and the generalized `run_fresh_unit`. On
   this repository the unit takes 2 child runs, matches the canonical result
   exactly, and records about 2,800 resolutions, 388 reads and 42 held
   listings.

Still required (all six pieces remain required):

- **Piece 3.** Generalize the bound, mediated and zero-child owners by
  contract, plus the D71 consumer profile.
- **Piece 4.** The composed decision and run, the `C_C` contract, the
  composition gate and evidence, the signer instances and the capability
  lifetime above.
- **Piece 5.** The caller route and the fresh release purpose, including the
  roadmap-route amendment.
- **Piece 6.** The counter and the controls.
- **The P_D selection gap.** Close it or keep it stated.

The work is batched: one union re-pin of the driver and documentation
authority, then one focused qualification per batch.

## Consequences

- Labelled test-trust runs label behaviour only.
- **Row 2 closes only after:**
  - all six pieces;
  - source and counter review;
  - a production run under a legitimate operator configuration;
  - installed and platform scope (canonical outside Linux aarch64);
  - independent frozen-candidate review.
- Row 9 measures any saving.
- The admitted-source continuation still rebuilds every node.
- Rows 1 and 3 still need reuse for other pipelines.
- All nine TEST-CACHE rows and the release scope stay open.

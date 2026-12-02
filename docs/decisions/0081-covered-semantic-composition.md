# ADR 0081: Covered semantic composition for project documentation

- Status: Proposed, revised after the independent design review of
  2026-12-01 (TEST-CACHE-001 row 2) and the R2 direction of the same day.
  The direction is accepted for the documentation consumer. The graph-core
  extraction, the read and list port and the fresh-only unit are built. The
  operation-purpose guard is built and active. The per-contract core, the
  resource scope, the exact `C_D` and `C_C` contracts, the stamp-catalog
  `P_D` selection and the composed operation over the real mediated,
  zero-child `P_R` are built INACTIVE, and so is the documentation unit's
  native mediation (runtime and held link-target metadata; see
  Implementation status, including its open gaps). Nothing is activated.
  Reuse is
  NOT approved. This ADR grants no reuse, SKIP, signing activation, key,
  trust or acceptance, and it closes no row.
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
  - the operation's RESOLVED purpose is `development` (see *Fresh release
    purpose*: any `release-fresh` source dominates); and
  - the operator-private `development-evidence.json` names the composition
    profile `documentation-authority@1`, AND that profile is in
    `REVIEWED_COMPOSITION_PROFILES`.
  Anything else is canonical. `REVIEWED_COMPOSITION_PROFILES` is empty, so
  today every route is canonical and no configuration is read for it. If the
  route ever resolved to composed before the composed run exists, the command
  refuses (`project.documentation_composition_unavailable`) rather than
  report a canonical result as composed.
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

Environment and CI heuristics are not the authority that enables a route. The
authority is an explicit, typed operation purpose that the caller supplies
before any prerequisite runs (`literate_ai/operation_purpose.py`):

- **Values.** `LITAI_OPERATION_PURPOSE` and `--purpose` take
  `release-fresh` or `development`. Any other non-empty value refuses, even
  when the other source says `release-fresh`. Absent means canonical, so the
  default is fresh.
- **Dominance, both directions.** `release-fresh` from ANY source wins over
  `development` from any other source:
  - a `release-fresh` environment with a `development` argument is
    `release-fresh`;
  - a `development` environment with a `release-fresh` argument is
    `release-fresh`;
  - a recognised CI environment (`CI`, `GITHUB_ACTIONS` or `GITLAB_CI` set to
    a true value) is `release-fresh`. CI is an additional fresh-only signal,
    never an enabling one.

  A development hint (a configuration naming a profile) is never a purpose.
  A resolved `release-fresh` operation never reads the hint at all.
- **Nested calls.** Before acting, each caller propagates its purpose into
  the environment its nested calls inherit, and acts on the value the
  propagation returns. Propagation first RECONCILES the resolved purpose with
  the destination's CURRENT purpose and CI signal under the same dominance,
  validating both. So a cached `development` resolution can never downgrade a
  nested `release-fresh` scope, and an invalid destination refuses with
  nothing written. Both callers (`check_roadmap_dependencies.py` and
  `litai project documentation-review`) call it inside their typed purpose
  handler and use only the reconciled value.
- **Make prerequisites.** `release-check` lists `documentation-review` as a
  prerequisite, which runs BEFORE the recipe sets its release environment.
  The Makefile therefore:
  - sets an exported `override LITAI_OPERATION_PURPOSE := release-fresh` for
    the WHOLE invocation whenever `release-check` is a goal, so a prerequisite
    built earlier for another goal (`make documentation-review
    release-check`) also gets it;
  - also sets it as a target-specific exported override on `release-check`,
    which Make applies to its prerequisites;
  - refuses a command-line `LITAI_OPERATION_PURPOSE`, because a command-line
    value would override the release value in every recursive Make.

  `run_checkpointed_gates.py` passes its environment unchanged, so every
  nested gate Make sees `release-fresh`. A developer shell that exports
  `development` is overridden for the whole release tree.
- **Controls.** The tests evaluate the REAL Makefile lines with GNU Make
  (prerequisite, recipe and nested Make; both goal orders; command-line
  refusal; non-release targets keep the environment value). They show that an
  engaged TEST profile under `release-fresh` or CI takes the canonical
  roadmap route with no unit and nothing published, and that the direct
  canonical behaviour is unchanged.

**Roadmap route (changed).** `scripts/check_roadmap_dependencies.py` is the
first recipe line of `documentation-check`, which is in `RELEASE_GATES` and
in `validate-preflight`. It used to engage the row-9 route on `routing_hint()`
alone, so on a host with a reviewed profile a release run could have taken
the development route. It now resolves and reconciles the purpose first and
engages the route only for a reconciled `development` AND an engaged hint. An
invalid purpose is a typed Unknown (exit 2) before any check. The route's
development semantics, failure rules and deadline rules are unchanged. Its
configured-route tests now declare `development` explicitly.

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
are covered, because it runs in process. `C_C` therefore has its own
execution, input and trusted-computing-base contract
(`contracts/documentation_composition.py`, `composition_contract_document`):

- **Execution.** In process, entry
  `documentation_composition:compose_participant_outcomes`. It reads no file,
  environment, clock or randomness.
- **TCB and approval.** The TCB is the composition module, its contract
  module and the identity module. Its approval is an EXTERNAL reviewed
  artifact, never data inside the TCB (an in-file digest would be
  self-referential): `contracts/documentation_composition_approval.py`
  (`REVIEWED_TCB_APPROVALS`) holds the exact canonical bytes of each approval
  artifact, naming the schema, the exact `C_C` contract identity, the
  profile, every TCB module in order as an exact `[module, digest]` pair
  with the sha256 of its CURRENT bytes, and a non-empty provenance review.
  Provenance is that repository module, reviewed and pinned through the
  existing canonical review authority; no caller, file or environment can
  supply an artifact, and approval grants no key or signer. The profile must
  also be in `REVIEWED_COMPOSITION_PROFILES`. The approval set is EMPTY, so
  the final linearization never accepts (`composition-contract-unreviewed`).
  Real approval is achievable: a reviewed source change appends the artifact
  `approval_artifact_bytes` returns for the reviewed TCB, without changing
  the TCB bytes.
- **Inputs.** Exactly one owner-issued `ParticipantOutcome` per participant.
  Only the operation's live resource scope can issue one, only once, only
  for a pin that operation derived, and only while it holds the
  participant's original capability. Each names its coordinate, consumer
  contract, pin, status and shared-coordinate digests.
- **Original-owner admission.** Outcomes, the composition and the
  publication permit follow the existing original-owner pattern (as for the
  native-root issued diagnostics). The live scope keeps the EXACT object
  with a snapshot of its immutable facts. It admits only that object, and
  only while the scope is live: entered, not closed, the active scope of
  this execution context (a context variable, not a class flag), and in the
  process and thread that entered it. It refuses:
  - a copy, a `dataclasses.replace` result, or an in-place fact change;
  - a record of a foreign or closed scope;
  - any use from another thread or process.

  Records and the scope refuse copying and serialization. A unit FAIL stays
  the verdict: a forged PASS copy of an issued FAIL is refused, and the
  original FAIL composes to the FAIL verdict.
- **Never inputs.** A caller-supplied PASS or status, a cached authority
  marker, or stored composition evidence used as a participant outcome.

`C_D` (`documentation_consumer_contract_document`) binds the unit contract
identity, the coordinate and pipeline, the inputs table above, the typed
outcome, the stamp-catalog currentness contract below and the kept residuals.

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

**What an unchanged sibling opens: the stamp-catalog `P_D` selection.**
Deriving `P_D`'s content pin needs every documentation byte, so a selection
that derives it is a full scan. That violates the requirement and is no
longer the design. `P_D` is selected from an owned stamp catalog instead
(`adapters/documentation_stamps.py`; contract in `C_D`):

- **Capture.** It happens inside the documentation observer's ONE capability
  lifetime, after the final recheck of the held closure and the
  re-observation of every served resolution, and only for a PASS. Each
  consumed coordinate gets exactly one no-follow `lstat`. Then the held
  closure is rechecked again and every resolution re-observed again, so the
  stamps lie between two successful rechecks of the exact pinned bytes. A
  failure is Unknown and no catalog is returned. The coordinates and the
  fields compared, by role:
  - **Full stamp** (kind, device, inode, mode, size, mtime and ctime):
    - every pinned file and the agent skill (`content`);
    - every held directory (`listing`);
    - both candidate project-definition paths, present or absent
      (`definition`);
    - the approved unit module files, under the package anchor (`unit`).
  - **Identity only** (kind, device and inode):
    - every ancestor component (`component`);
    - every local link target, and the lexical configured path of every
      resolution (`target`).
  - **Absences.** The nearest existing ancestor of an absent coordinate is
    upgraded to a full `listing` stamp, so a created entry is seen.
  - **Runtime.** The interpreter executable, both the lexical path and its
    realpath (`runtime`).
- **Racy entries.** A full stamp whose mtime or ctime is within 2 s of the
  capture start makes the WHOLE catalog unusable. A later write in the same
  filesystem tick could otherwise leave it equal.
- **Selection.** `select_documentation_participant` does two things:
  - one `catalog` lookup of the owned candidate (pin, catalog, catalog
    identity);
  - `lstat` of exactly the catalogued coordinates, recorded as `stat`.

  It opens, reads and lists NOTHING. A missing or invalid candidate, a racy
  catalog, an anchor mismatch or any changed stamp is RUN. In a RUN the unit
  reads its inputs, because the participant may have changed.
- **Why equal stamps mean equal inputs.** Every write to a file or a listing
  moves its ctime, which an unprivileged writer cannot set. A replaced,
  renamed-in or retyped component changes identity or kind.
- **Residuals.** Two remain:
  - resetting the wall clock, or a privileged raw-device write;
  - runtime and stdlib currentness beyond the executable stamp, which stays
    behind the native residuals.
- **Owned catalog boundary.** In production, the candidate is the ADR 0078
  evidence index entry for (repository, `C_D` identity, runtime target), and
  the catalog object is reached by the CAS digest named in that entry's
  verified graph. That wiring is NOT built while signing is inactive. The
  selection takes the candidate through a port.
- **Exact claim.** An unchanged `P_D` (only `P_R`'s release policy changed,
  in place) performs 0 opens, 0 reads and 0 listings of its inputs. It
  performs 1 catalog lookup and N `stat` observations of its OWN catalogued
  coordinates. The counter shows this through the real observer.
- **Conservative cases.** These cause a false RUN, never a false reuse:
  - a top-level entry created, removed or renamed (for example an editor's
    atomic rename of a root file) perturbs the root listing stamp whenever an
    absent project-definition candidate upgraded the root to a listing;
  - any change within 2 s before capture.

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
- **Residual: link-target metadata.** In the FRESH unit, link-target
  metadata is a pathname observation, re-observed at close and not held; that
  unmediated subject keeps `documentation-link-target-metadata-unheld`. The
  natively mediated unit answers every resolution from HELD listings of the
  same closure (Implementation status, item 24); a walk outside held custody
  keeps the residual for that observation.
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
`finally`. The inactive `OperationResourceScope`
(`adapters/documentation_composition.py`) implements it for the composed
operation:
- it is not re-entrant, and it is single-use;
- `adopt` holds the SAME object, and adopting a different object for a
  participant that is already held refuses
  (`capability_replacement_refused`);
- `recheck` goes through every original capability in adoption order;
- `release` runs once, in reverse order, on every unwind path, and a later
  recheck refuses.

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
   operation derived (`scope.derive`). It is never read from stored evidence. Stored
   composition evidence is trusted only when its graph verifies and is
   current, and the participant bindings it names equal the ones this
   operation trusted or published. On a miss, the in-process composition runs
   under `C_C`. It needs both owner-issued outcomes from THIS operation, and
   the shared-coordinate digests must be equal. A participant FAIL is the
   verdict.
4. **Pre-publication boundary.** Before the composition's single index
   rename, `prepublication_boundary` refuses a MIXED composition and
   rechecks every held capability. Mixed means any of:
   - an outcome from another operation;
   - a pin this operation did not derive;
   - a non-PASS composition.
5. **Linearize and release.** `final_linearization` is the ONLY acceptance.
   It rechecks every original capability, refuses an unreviewed `C_C` TCB,
   checks the original deadline LAST, and then the scope releases.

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

- **What is published, and what is accepted.** These are different claims.
  An end-only recheck cannot show that no stale composition was PUBLISHED
  before it, so this ADR does not claim that. The exact claims are:
  - **No MIXED composition is ever published.** The pre-publication boundary
    refuses outcomes from another operation, pins this operation did not
    derive, differing shared-coordinate digests and a non-PASS composition.
    It also rechecks every held capability immediately before the rename.
  - **A published composition can be non-current.** The boundary narrows
    the window before the rename but cannot close it: a mutation can land
    between the boundary and the rename, or after the rename. Such a record
    is still a true exact-pin history for the participant pins it names.
  - **No mixed or non-current composition is ever ACCEPTED.** Acceptance
    happens only at the final linearization, after every original
    capability is rechecked.
  - **Retained history is exact-pin only.** Only valid exact-pin participant
    histories, exact-pin composition records and orphan objects may remain.
    None is ever presented as current. The next operation derives new pins
    and misses unless the inputs are byte-for-byte back at those pins, and in
    that case the record is true again.

  No history is deleted to force a stronger claim. No transaction is
  claimed or proposed.
- **Mutations by phase.**

  | Mutation lands | Result |
  |---|---|
  | After a participant's publication, before the pre-publication boundary | The boundary recheck detects it. The result is Unknown and no composition is published. The participant's evidence stays true for its exact old pin and is never presented as current. |
  | Between the boundary and the composition's rename, or after the rename and before reporting | The final linearization recheck detects it, and the step reports Unknown. The published record is a true exact-pin history and is never accepted. The next operation derives new pins and misses. |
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
| none (warm) | nothing | `P_R`, `P_D`, `P_C` | `P_R`: its own selection reads; `P_D`: 1 catalog lookup and N `stat`, with 0 open, read or list |
| release policy outside documentation roots (in place) | `P_R`, `P_C` | `P_D` | `P_D`: 1 catalog lookup and N `stat` of its own coordinates, with 0 open, read or list |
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

Built earlier (fresh-only; no reuse):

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

Built in this batch:

4. **Operation purpose (piece 5, ACTIVE).** `operation_purpose.py`, with
   dominance and reconciling propagation. The Makefile goal-wide override,
   target-specific override and command-line refusal. The roadmap route now
   requires a reconciled `development`. `documentation-review --purpose`.
5. **Per-contract core (piece 3, inactive).**
   - **Contracts.** `contracts/documentation_composition.py` holds the exact
     `C_D`, `C_C`, profile, stamp-currentness and signer-scope contracts. The
     signer scope document's workflow IS the contract identity, so a `C_R`
     signer can never sign `C_D` or `C_C`.
   - **Owner.** In `development_evidence.py`, the owner's document check now
     takes a `ConsumerPinShape`. Only the unchanged `C_R` shape is
     registered; the `C_D` and `C_C` shapes refuse
     (`consumer_shape_unregistered`).
   - **Empty review sets.** `REVIEWED_COMPOSITION_PROFILES`,
     `REVIEWED_PARTICIPANT_CONTRACTS` and `APPROVED_COMPOSITION_TCB` are all
     empty.
6. **Resource scope and composition core (piece 4, inactive).**
   `adapters/documentation_composition.py` holds:
   - the I/O ledger;
   - the scope;
   - scope-issued outcomes;
   - `C_C`;
   - the pre-publication boundary;
   - the final linearization.
7. **`P_D` no-unrelated-open selection (inactive).**
   `adapters/documentation_stamps.py`, plus capture inside the observer
   (`stamp_catalog=True`; no production caller).

Built in the piece-6 batch (PARTIAL; inactive; NOT complete):

8. **Composed operation, wired to the real owners.**
   `adapters/documentation_authority_run.py` runs `P_R`, `P_D` and `P_C`
   inside ONE `composed_operation` (`_exclusive`) and ONE
   `OperationResourceScope`, under ONE `DevelopmentEvidenceDeadline` from
   route entry. Every decision is the owner's `_ConsumptionSession`
   (`decide_in_operation`) and every run is the owner's producer body
   (`produce_in_operation`), with the participant's pin shape. Those two
   entries take NO gate: the owner always uses its production gates. Only
   registered shapes are accepted, and `C_D` and `C_C` are NOT registered,
   so in source every `P_D` and `P_C` decision is RUN, nothing of theirs is
   published, and the final linearization refuses
   (`composition-contract-unreviewed`). A participant FAIL is the verdict.
9. **Publication seam.** The producer calls an observation's
   `publication_guard` (only `P_C` has one) after every mutable callback, gate,
   configuration and trust recheck, immediately before the original final
   deadline and the single rename; it is the full pre-publication boundary.
10. **Catalog storage.** `P_D`'s manifests object (M) holds its closure
    inputs and the stamp catalog, so the catalog is signed in the exact pin's
    graph. A selection hint keyed by (repository, `C_D`, target, project
    root) points to the pin. The zero-child `P_D` decision rebuilds the
    documents from its OWN S and M objects and reaches a SKIP only after the
    owner verified the complete signed graph; a raw or self-hashed catalog
    never decides.
11. **Stamp eligibility and runtime racy.** Only ext4 and xfs on a
    non-anonymous block device named once by the mount table are eligible;
    everything else (network, FUSE, overlay, tmpfs, btrfs, unknown) is RUN.
    The runtime role is racy-checked. The mount-table open and read are
    charged.
12. **Complete shared coverage.** A participant marks every coordinate it
    pinned inside the other's declared inputs as REQUIRED; an omission is
    `composition-snapshot-incomplete`, a disagreement is
    `composition-snapshot-mismatch`, and an empty intersection never
    composes.
13. **Caller route.** `documentation-review` passes the composed runner to
    `_documentation_catalog` through a typed context variable;
    `--record` stays canonical. The configuration hint reads nothing and
    returns no profile, so the route stays canonical.
14. **Operation meter.** `adapters/operation_meter.py` charges this
    process's audit events (open, listing, launch), a `/proc/self/io` delta
    and the actual Ed25519 sign and verify calls, by participant and phase,
    within the limits its docstring states (no child-process I/O, process-wide
    read attribution, observer overhead included). It is NOT a universal
    all-I/O measurement.

Built in the R2 successor batch (inactive; not complete):

15. **Configuration-owner sibling-open gap closed.** The ADR 0078
    release-signer isolation is captured ONCE per composed operation, in
    `P_R`'s selection phase (`P_R` owns the release policy), by
    `release_evidence.delegate_release_signer_isolation`. It is issued only to
    the genuine, live `OperationResourceScope` and admitted under the
    original-owner pattern: the exact issued object; its keys, isolation,
    closure, root, scope, process and thread snapshotted at issue; the scope's
    own liveness method (never a stored callable). Copies, serialization,
    attribute changes, caller-built or raw isolations, a foreign, replaced or
    closed scope, another thread or process are refused
    (`release_isolation_invalid`). `P_D`'s and `P_C`'s configuration loads
    compare their key with it and re-admit it at every trust use (in memory,
    no file). The operation holds it as a `shared` capability: the
    pre-publication boundary and the final linearization re-observe its bytes,
    and a `P_D` publication re-observes it through its `publication_guard`
    immediately before the rename. Standalone loads are unchanged (each
    captures and holds its own isolation). Result: `P_D`'s selection and
    decision open, read and list NOTHING under the project root (the counter
    asserts it through the real observer). Stated exception: a `P_D` RUN that
    PUBLISHES re-observes the isolation inputs (project-definition and
    release-policy placements, the selected policy, its trust document)
    immediately before its rename; an unchanged `P_D` never does.
16. **Real mediated, zero-child `P_R`.** The production runner uses the
    reviewed row-9 route: the decision is `MediatedInputObserver` (starts no
    process), a miss runs the mediated `BoundUnitBridge` through the
    pre-execution `RunUnitGate`. A reuse takes its verdict from the
    graph-verified S (only a PASS is ever published). A FAIL's original
    capability is the held bound state's input recheck
    (`require_inputs_current`), never a pin. The counter asserts 0 launches in
    `P_R`'s warm selection, decision and runtime.
17. **External `C_C` TCB approval.** The approval data moved OUT of the TCB
    into `contracts/documentation_composition_approval.py`
    (`REVIEWED_TCB_APPROVALS`, EMPTY): exact canonical artifact bytes naming
    the schema, the `C_C` contract identity, the profile, every TCB module in
    order with the sha256 of its current bytes, and a non-empty provenance
    review. Provenance is that reviewed, pinned repository module; no caller,
    file or environment can supply an artifact, and it grants no key or
    signer. In-file approval sets were removed from the TCB modules and are
    never read. Controls: exact artifact approves (TEST patch only); a changed
    TCB byte, a missing module, another contract or profile, an
    unprovenanced, non-canonical or extra-field artifact and a
    self-referential in-file approval refuse.
18. **Meter observer tail.** Both `/proc/self/io` snapshot reads are the
    observer overhead (start inside the delta, end after it), its two opens
    are labelled `observer:` records outside the `os:` counts, and operation
    read + overhead is the true total.
19. **Real-owner classes pass.** The counter, control and deadline classes
    run with real behaviour; the INCOMPLETE skips are removed. The cold
    failure was the fixture release policy (not a valid ReleasePolicy, so the
    producer's isolation refused); the fixture now uses this repository's real
    policy without its goal manifest.
20. **Nested meter segments.** A nested charge's whole footprint (its delta
    and its end snapshot) is subtracted from the enclosing aggregate, so the
    outer segment never re-counts the inner operation or the inner observer;
    each observer is counted once; an unmeasured inner segment makes the outer
    read None.
21. **Stable `C_C` target.** `T` for `C_C` is the in-process entry, the TCB
    module names and the platform (`composition_target_identity`), never the
    participant pins (which the pin binds), so a configured `C_C` trust stays
    valid across participant changes. The earlier pin-derived target made
    every post-change composition publication `unconfigured`.
22. **Candidate pin binding.** A `P_D` stamp candidate whose pin differs from
    the documents it carries never decides (RUN, `candidate_pin_mismatch`).
23. **Deadline.** The operation checks its ONE original deadline after the
    composition publication and before the final linearization, so an expiry
    there is the distinct `deadline_expired` Unknown (the final linearization
    still checks it last).

Built in the native-mediation batch (inactive; not activated; unqualified
until the focused run and review):

24. **Native `P_D` mediation.** `adapters/documentation_mediated_unit.py`
    runs the documentation unit under the roadmap unit's canonical pattern,
    with the SAME owners: a bound state (unit-module, startup-source and
    served-stdlib closures, the sealed archive and the owned directory), ONE
    `MediationAuthority` over the reviewed runtime namespace
    (`runtime_namespace_specs`, `require_runtime_namespace`), the zero-child
    input projection with the documentation launch inputs, and the final
    child's LIVE witness. Its bound bootstrap is approved by digest
    (`APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST`, a new mediated unit
    contract; the fresh contract is unchanged). The child reads nothing:
    documents, skill, asset names, resolutions and every stdlib module are
    served from pinned custody. The producer issues the native closure only
    through `issue_witnessed_subject_closure` (the authority verifies the live
    witness for exactly the S subject), and `kernel-provided-inputs` closes
    only through `closed_residuals` of that witness. A mediated S drops
    `documentation-unit-runtime-not-mediated`.
25. **Held link-target metadata.** `HeldLinkTargets` derives each answer
    from `pin_listing` capabilities of the observation's ONE closure (no
    pathname answer is served without it): a `link` entry is `symlink`, an
    absent entry or a non-directory followed by a name is `missing`. Every
    held answer is cross-checked with the canonical `resolve_link_target`
    (disagreement: Unknown). A walk above the root, or `..` after an absent or
    non-directory component, is unheld and keeps
    `documentation-link-target-metadata-unheld` open. The closure's recheck
    relists every held listing through the SAME descriptor at close and at
    the final linearization, and every held link-target listing is a FULL
    `listing` stamp in the catalog (Codex held-listing stamp counter), next to
    the component and target identity stamps.
26. **Production residual gate.** `production_residual_gate` no longer always
    misses `P_D`: for `C_D` documents of a mediated S it accepts the per-subject
    native closure (D61, re-derived from S) and a new, separate, FOR REVIEW
    documentation consumer-input closure table
    (`DOCUMENTATION_CONSUMER_INPUT_CLOSURES`, folded into `C_D`, the roadmap
    consumer policy unchanged) only when neither documentation residual nor
    `kernel-provided-inputs` is open and the target is the profile runtime's.
    The F/Unknown semantics are unchanged: a participant FAIL is the verdict;
    support is established before execution (the reviewed `RunUnitGate` now
    gates `P_D`'s run too); no fallback starts after execution.
27. **Zero-child `P_D` consumer.** The stamp-catalog decision launches
    nothing. It binds its OWN projection (runtime namespace and archive; no
    process), re-derives the open residuals from the signed S (the kernel
    attestation checked against that projection, the held record), and issues
    the consumer closure only when S carries exactly that projection. The
    served stdlib coordinates are full stamps in the catalog. A missing or
    unlisted operator profile keeps every residual (RUN).
28. **Production `RunUnitGate` path in the composed tests.** The production
    runner (`production_composed_runner`, test-only overrides for the TEST
    trust loader and revision) runs `P_R` and `P_D` through `RunUnitGate`;
    composed tests assert both gates start on a cold run and neither is called
    on a warm run, under the REAL residual gate for `P_R` and `P_D`.
29. **Cross-process concurrent producers.** Two producer PROCESSES run the
    production runner concurrently on one project and one TEST trust; a later
    operation must reuse and accept the converged, verified chains.

Amendment (TEST-CACHE R1/R3 activation preparation; inactive):

30. **Optional composition profile field.** Item 13's record that the hint
    reads nothing was true when written and is kept. Later, the
    development-evidence configuration (`@1`) gained ONE optional field,
    `composition_profile`, alongside the existing optional
    `mediated_profile`. Absent or `null` keeps the previous behaviour
    (canonical); any other value must be a name in
    `DEFINED_COMPOSITION_PROFILES` (`documentation-authority@1`), otherwise
    the configuration refuses (`composition_profile_invalid`). Older
    configurations keep their behaviour; no forward compatibility is
    claimed (an older strict reader may reject a configuration that names
    the field). A DEFINED name is not a REVIEWED one:
    `REVIEWED_COMPOSITION_PROFILES` stays empty, so the route stays
    canonical. `configured_composition_profile()` reads only that field
    (bounded, private-guarded; no trust is granted) and treats a refusal as
    canonical; it is consulted only for a reconciled `development` purpose
    while some profile is reviewed. `contracts.documentation_composition`
    is a `C_C` TCB module, so any approval artifact must name its final
    bytes. This item approves no activation step.

Still NOT met (open gaps):

- **Meter limits.** The operation meter charges this process's audit events
  (open, listing, launch), a `/proc/self/io` delta and the actual Ed25519
  calls. Child-process opens and reads are NOT measured (only launches); a
  concurrent thread's I/O is misattributed to the enclosing segment; the
  nesting and unavailable-counter cases are covered by Codex counters only at
  the depths they tested. There is NO universal all-I/O claim.
- **Activation.** Nothing is activated. `C_D` and `C_C` stay unregistered,
  `REVIEWED_COMPOSITION_PROFILES` and `REVIEWED_TCB_APPROVALS` are empty, the
  key-purpose gate stays closed in source (TEST-patched in tests), the
  composition keeps `composition-participant-residual`, and no key, signer,
  configuration or approval exists.
- **Residual window.** Stamp currentness keeps its stated residuals (wall
  clock reset, raw-device writes). A held link-target listing makes `P_D`
  conservative: any entry added, removed or renamed in a linked directory is
  RUN.

Still required:

- Exact source and counter review of items 24 to 29, including the bound
  bootstrap, payload and inventory, and the documentation consumer-input
  closure table.
- Signer instances: none are created, and no key exists.
- The actual approval artifact after that review.
- Production evidence under a legitimate operator configuration (none exists).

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

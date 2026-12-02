# TC activation review bundle: C_D / C_C reuse (TEST-CACHE-001 R1, R2-adjacent, R3)

Purpose: everything an independent source/counter/authority review needs to
decide whether the documentation-graph participant (`P_D`, contract `C_D`)
and the documentation-authority composition (`P_C`, contract `C_C`) may be
activated for development reuse, and through which callers. This bundle
ACTIVATES NOTHING. In source every approval set and registration stays
CLOSED/EMPTY (section 6 lists them). Branch `work/test-cache-r136`
(tc-r136-wt); contract text: ADR 0081 (`docs/decisions/0081-covered-semantic-composition.md`),
PTD (`docs/roadmap/pinned-test-dispatch.md`) rows :84-98, `TC-R13-DESIGN.md`.

Status words: the C_D/C_C contracts and counters are ACCEPTED (A1/A2, Codex,
section 8) for 626662706 with the section 1 identities; they stay built
INACTIVE, and A3-A9 are NOT granted. R1/R3 are NOT closed by inactive
wiring; R9 (measured benefit) is open. What closes R1/R3, and the scoped
in-process `C_C` TCB proof that A5/A6 need, are in
`TC-R1R3-SCOPED-ACTIVATION.md` (implemented INACTIVE after 9d4bf5762).

## 1. Exact identities at the bundle's source (compute again after any edit)

Source: branch `work/test-cache-r136`, reviewed source commit
`626662706e1fc697855d166b75ca4e30c5ab7af3` (diff 7b3f40bd7..626662706 sha256
`52f04ff08212cbe931294e4dbe76c61514e17679616f54f72c7d38e0f3339e4e`; union
fe7d2ff40..626662706 over `src/literate_ai` sha256
`b57121b1438475b0a7b410b32f70a40ac1c2dc6e1772815ccf8b63f01390794a`). The
re-pin commits after it (section 7) change no source bytes.

| Item | Value |
|---|---|
| `C_D` consumer identity (`documentation_consumer_identity`) | `sha256:0f010fb788a23d7571046bc448d8d5402eb41c8e6f05622aaae852a71abe8c26` |
| `C_C` consumer = contract identity | `sha256:613aa09917dd3bf3d0ac849ac7b2041f06808dbd915a3cb5f945c23af20d63bf` |
| `C_C` target (`composition_target_identity`) | `sha256:faf574b008d8a1d9710e67bd63ae6ae7ae237ede0fbe399b5b7fa7e806828ffa` |
| TCB `adapters.documentation_composition` | `sha256:084235ddef59803822f0bf10091a7c52e0fe00a57e663cbc13eee464937a9ac0` (at 626662706; was `78483b13…0bafa` at 7b3f40bd7 before the foreign-release and definition-binding repairs) |
| TCB `contracts.documentation_composition` | `sha256:73863cac4a39105bfbddbccbc853fb777358746888de3cd84ef6d49e78fcba3b` (changed in this batch: `DEFINED_COMPOSITION_PROFILES`) |
| TCB `contracts.identity` | `sha256:730437c1a4ac356474b45d6b260dbf16b76a42bff3125d1674d0627fc4b2fb3b` |
| Profile name | `documentation-authority@1` (`COMPOSITION_PROFILE`) |
| Shared coordinates | `framework-release-policy`, `goal-manifest`, `selected-queues`, `project-definition` |
| Composition residuals | `composition-participant-residual`, `composition-participant-not-current`, `composition-snapshot-mismatch`, `composition-contract-unreviewed` |

The `C_C` approval artifact (section 6) must name exactly the TCB digests of
the FINAL reviewed bytes; any later byte change invalidates it by
construction (`_module_digest` at final linearization). A4 edits
`contracts.documentation_composition` (a TCB module), so A5 is generated
AFTER A4 and the digest above for that module will change then. The TC-R1R3
batch changes no TCB module: all three digests above are unchanged.

## 2. Closure inputs and invalidation rules (the contract under review)

All decisions go through the one owner (`development_evidence._ConsumptionSession`
via `PinDispatchService`, fresh markers). A SKIP needs: registered shape;
complete signed graph verified; trust policy scoped to exactly (repository,
workflow = consumer contract, target, store); current revocation/validity; an
EMPTY production residual gate at the tail; the closing recheck.

### `P_D` (coordinate `documentation-graph`, `C_D`)
Closure inputs (served to the mediated child; the child opens nothing):
1. bytes of every file under the documentation roots (filesystem walk:
   ignored files included), the agent skill bytes;
2. held directory listings of every directory walked (pinned through the
   same no-follow descriptor; full listing stamps in the catalog);
3. every link resolution, derived from HELD listings and cross-checked with
   the canonical `resolve_link_target` (a walk outside held custody keeps
   `documentation-link-target-metadata-unheld` open: RUN);
4. the approved unit modules and bound bootstrap (digests), the served
   stdlib closure, the mediated runtime namespace and archive;
5. `C_D` = mediated unit contract + documentation consumer policy
   (including `DOCUMENTATION_CONSUMER_INPUT_CLOSURES`, FOR REVIEW);
6. target `T` = the profile runtime's documentation target identity;
7. the held interpreted definition: the caller's snapshot manifest bytes,
   pinned into the same held closure as `definition:<rel>` with
   `expected_content` (`observe_project_documentation_unit(...,
   bind_definition=True)`) and rechecked with every other input. A mismatch
   is Unknown (`capture:inputs.closure_capture_drift`); a project without a
   snapshot is Unknown (`definition_unbound`). On reuse, a candidate whose
   recorded definition label/content differs from the caller's snapshot is a
   miss (`candidate_definition_mismatch`).

Invalidation (any one => RUN): a byte, listing entry, link-target listing,
served stdlib module, runtime identity, `C_D` or `T` change; a stamp that
fails currentness or a filesystem not eligible for stamps (only ext4/xfs on a
named block device); a missing/unlisted operator mediated profile; trust,
revocation, expiry; any open residual; mutation during the operation
(Unknown, nothing published).

### `P_R` (unchanged, `C_R`, already registered)
See ADR 0077-0079; its release policy is its own (not `P_D`'s).

### `P_C` (coordinate `documentation-authority`, `C_C`)
Inputs: the two participant bindings this operation trusted or published,
each participant's snapshot of the shared coordinates (complete shared
coverage: an omission is `composition-snapshot-incomplete`, a disagreement
`composition-snapshot-mismatch`, an empty intersection never composes),
`C_C`, its in-process target. Invalidation: any participant pin change or
non-current participant, a snapshot mismatch, an open composition residual,
an unapproved TCB.

## 3. Counter evidence (focused, labelled TEST trust; DEV only, not production evidence)

**Correction (after Codex review of a6bc695f2).** The earlier text said only
the registry and approval were patched. That was incomplete. The counters run
the real mediated roadmap unit, the real documentation unit and the real
evidence owners UNDER these TEST overrides, entered by
`enter_test_trust` (`tests/support/documentation_authority_fixtures.py`)
inside each test:

| Override | run5 (a6bc695f2) counters | counters from this batch |
|---|---|---|
| `REGISTERED_PIN_SHAPES` + `C_D`, `C_C` | patched | patched |
| `REVIEWED_COMPOSITION_PROFILES`, `REVIEWED_TCB_APPROVALS` (exact current TCB bytes) | patched | patched |
| `production_residual_gate` | `test_gate` (EMPTY for every participant) | REAL gate for `P_R` and `P_D`; `test_gate` (EMPTY) for `C_C` documents only (source keeps `composition-participant-residual` open) |
| `production_key_purpose_gate` | `test_key_gate` (EMPTY) | `test_key_gate` (EMPTY) — explicit TEST exception; the source gate stays closed |
| stamp wall clock | `later_ns` (+10 s; fixtures are younger than the racy margin) | same |
| signing keys | FIXED PUBLIC TEST SEED fixture files in a temporary directory | same |

The fixed public test seed files are FIXTURE CREDENTIALS only: they are not
operator provisioning, not the ADR 0078 development key and not K0, and they
sign only into a temporary store.

Existing (`tests/critical/test_documentation_authority_run.py`, test gates):
warm = all reuse with no `P_D` child, listing or documentation open; release
policy => {R, C}; ordinary document => {D, C}; shared queue => {R, D, C};
mutation after owner checks never publishes a mixed composition; shared
change between decisions => snapshot mismatch; forged catalog/pointer never
skips; interrupted publication => later miss; concurrent producers converge;
deadline expiry per phase. `test_documentation_native_mediation.py`
`RealGateComposedTests` / `ProductionRunnerTests` already use the real
participant gates.

New (`tests/critical/test_tc_activation_counters.py`, REAL participant gates
from this batch on; baseline cold run + warm all-reuse in every test):
- agent skill change => {R reuse, D run, C run};
- new linked document (listing + bytes) => {R reuse, D run, C run};
- change in a directory outside every closure => all reuse, nothing published;
- new project-root entry => `P_D` and `P_C` never reuse (conservative held
  root listing for the skill's link);
- **served-stdlib METADATA touch** (every runtime-anchored `.py` stamp
  observed changed; injected at the `lstat` observation boundary, the host
  runtime is never written) => `P_D` EXECUTES, its recorded pin EQUALS the
  warm pin, and `P_C` REUSES. This is the contract: `C_C`'s inputs are the
  participant pin identities and shared digests, not whether a participant
  executed (run6 observed exactly this);
- **served-stdlib BYTE change** (one served module, `html/__init__.py`,
  changed in a PRIVATE OWNED copy read by the ORIGINAL read owner
  `_serve_stdlib` -> `PinnedInputClosure.pin`, plus that coordinate's stamp
  flip a real write would cause) => `P_D` executes with a DIFFERENT pin and
  `P_C` reruns and publishes;
- **runtime-target flip** (`documentation_target_identity` yields another
  runtime's `T`) => `P_D` and `P_C` never reuse;
- **`C_D` contract byte change** (the consumer contract document gains a
  field, so its canonical identity changes) => `P_D` and `P_C` never reuse;
- **`C_C` contract byte change** (same, composition contract) => `P_C` never
  reused;
- after a warm run, the SOURCE registry and EMPTY approval set => `P_D`/`P_C`
  never reuse and nothing of theirs is published;
- configuration field: absent/null => None; a defined name is held but the
  route stays canonical (`composition_profile_unreviewed`); unknown values
  refuse (`development_evidence.composition_profile_invalid`) in both the
  hint reader and the full loader; the hint maps a refusal to canonical.

Limits of these counters (stated, not hidden): the stdlib stamp flips are
observation-boundary injections and the byte change is served from a private
copy of one module (a real stdlib write would mutate the shared reviewed
runtime); the target and contract flips are identity substitutions
in the TEST process (a real new runtime or contract edit is a different
binary or source byte, which these model by its identity only); the
key-purpose gate and the `C_C` residual gate are TEST gates; all of it is
DEV evidence under fixture credentials.

## 4. Configuration (implemented in this batch)

`development-evidence.json` gains an OPTIONAL `composition_profile` field:
absent or `null` = canonical; any other value must be in
`DEFINED_COMPOSITION_PROFILES` (`{"documentation-authority@1"}`) or the
configuration refuses. It is held on `HeldDevelopmentEvidenceConfiguration`
and read for routing by `read_development_evidence_composition_profile`
(bounded, private-guarded; grants no trust). `configured_composition_profile`
returns it; it is consulted only when `REVIEWED_COMPOSITION_PROFILES` is
non-empty (it is empty), and a refusal is canonical. Nobody's configuration is
populated by this change.

## 5. Callers (implemented inactive)

`litai project documentation-review` (ADR 0081) and `litai project validate`
(8d57a1c3d): reconciled purpose first; `release-fresh` from argument,
environment or CI dominates; composed only for `development` AND a reviewed,
configured profile. Review question: is extending the blast radius to
`project validate` accepted (ADR 0081 open question 5)?

## 6. Activation steps and who must act (A3-A9 CLOSED in source)

The exact proof each remaining step needs, and their order, is in
`TC-R1R3-SCOPED-ACTIVATION.md` section 4.

| # | Step | Location | Who | Notes |
|---|---|---|---|---|
| A1 | Accept the exact `C_D`, `C_C` contracts and counters (sections 2-3) | this bundle | independent reviewer | ACCEPTED at 626662706 (section 8) |
| A2 | Accept `DOCUMENTATION_CONSUMER_INPUT_CLOSURES` and the documentation mediated unit / bootstrap digest | `contracts/mediated_consumer_closure.py`, `contracts/documentation_unit.py` | reviewer | ACCEPTED at 626662706 (section 8) |
| A3 | Register `DOCUMENTATION_PIN_SHAPE`, `COMPOSITION_PIN_SHAPE` | `adapters/development_evidence.py` `REGISTERED_PIN_SHAPES` | maintainer commit after A1 | NOT `:386`; separate line |
| A4 | Add the profile to `REVIEWED_COMPOSITION_PROFILES` | `contracts/documentation_composition.py` | maintainer after A1 | a `C_C` TCB module: precedes A5 |
| A5 | Add the `C_C` TCB approval artifact over the final bytes | `contracts/documentation_composition_approval.py` `REVIEWED_TCB_APPROVALS` | reviewer produces (`documentation_composition_gate tcb-approval`), maintainer commits | generated after A4 |
| A6 | Add the scoped `C_C` gate-closure record naming the A5 artifact's identity | `contracts/documentation_composition_approval.py` `REVIEWED_GATE_CLOSURES` | reviewer decision and artifact (`gate-closure`), maintainer commits | the universal `NATIVE_RESIDUALS_PENDING_REVIEW` / `KEY_PURPOSE_RESIDUALS_PENDING_REVIEW` constants are NOT blanked: the production gate subtracts the closable names only for a live `C_C` subject whose in-process TCB proof re-derives; the key-purpose gate needs no source change (it is already empty for A7's validated purpose-bound configuration) |
| A7 | Create the ADR 0078 purpose-bound development key and trust policy; write `development-evidence.json` with `composition_profile` | operator's private config | the OPERATOR only | never an agent; K0 untouched and unrelated |
| A8 | R2 `development_evidence.py:386` applicability guard | denied edit | the USER | external blocker, not reclassified |
| A9 | Production run under the legitimate operator configuration; R9 measurement | candidate | qualification owner | |

## 7. Re-pins (recorded by the coordinator after independent drift review)

Codex's union drift review at 626662706 (last pin commit fe7d2ff40; zero
production drift fe7d..9367; 9 driver-TCB source files reviewed; documentation
drift only ADR 0081 item 30) authorized the mechanical records. The
coordinator, not the drift's author, recorded them after all consequential
runs were terminal:

- lifecycle driver: `scripts/review_lifecycle_driver.py --record`,
  `sha256:425a42c8…8dda` -> `sha256:0cf7af34704f3418a4c292803bdd4e3f2d0adfef8935e35784e2a497312d30e3`,
  commit `9045fc4415fadaf016ba8327a30c07f0e7d822ab`;
- documentation authority: `litai project documentation-review --record`,
  marker `sha256:9f833b2a…7ad3b` -> `sha256:f704297c4a4a075c82b43324bc9da6373f8809d4bbc69268dd0c9cb115a532b9`,
  commit `1ffb2bf2489be4cdef64088d32ba4c08e3f15c62`; `--require-current` and the
  driver report are both `current` there.

## 8. Receipts at 626662706 (TEST trust; DEV only; not release qualification)

Logs under the private review scratch `tc-cons-tmp/`, each headed with
revision and interpreter; no skips. pl = 3.12.3 venv, tc = 3.15.2 venv.

| Run | Module | Tests | Result | Interpreter |
|---|---|---|---|---|
| run15 | test_documentation_composition | 44 | OK | pl |
| run16 | test_documentation_authority_run (composed controls) | 34 | OK | tc |
| run17 | test_tc_activation_counters | 15 | OK | tc |
| run18 | test_documentation_native_mediation | 18 | OK | tc |
| run19 | test_documentation_unit | 22 | OK | tc |
| run20 | test_tc_r13_validate_adoption | 9 | OK | pl |
| run21 | InactiveProductionTests.test_no_production_source_activates_or_calls_the_owner | 1 | OK | pl |

Total 143 tests, 7 passing cells. Baseline-negative: run13/run14 (new
controls fail on unfixed 7b3f40bd7; run14 isolated the stale-definition
control after run13's `scope_reentered` contamination). Limit: the
stale-definition baseline stops at its first subcase (fabricated caller
snapshot); the later real on-disk load/edit/capture race subcase passes on
626662706 but was not separately reached on the unfixed source.

Review decision (Codex): A1/A2 source + counter review ACCEPTED for
626662706 with the TCB digests in section 1. A3-A9 are NOT granted. Residual
`NATIVE`/`KEY_PURPOSE` constants stay; a C_C gate closure needs exact scoped
in-process TCB proof, not universal constant removal. That proof is
proposed and implemented INACTIVE in `TC-R1R3-SCOPED-ACTIVATION.md`
(section 6 rows A5/A6 updated to match); it is FOR REVIEW and grants nothing.

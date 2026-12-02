# TC-R13 design: closed covered units and their adoption (TEST-CACHE-001 R1, R3, R6)

Branch `work/test-cache-r136` (tc-r136-wt), continuing after Codex review of
fbfe50e5b. Supersedes the R1/R3 "no code" conclusion of `TC-R136-PLAN.md`:
reuse for every pipeline that can be made closed IS required by R1/R3; design
and review are part of the work. Boundaries kept: unknown means execute; no
verdict caching beyond the contract; native tools own native caches; R2's
denied `development_evidence.py:386` line, K0, signers, approval sets, shape
registrations and TCB approvals are NOT touched (authority table below).

Citations: PTD = `docs/roadmap/pinned-test-dispatch.md`; TCL =
`TEST-CACHE-001-LOG.md`; ADR 0077/0078/0079/0081 in `docs/decisions/`.

## 1. What "closed covered unit" means here (the test every candidate must pass)

From PTD:41-46, :84-86 and ADR 0077/0081, a pipeline is a closed covered unit
only when ALL hold:

1. **Enforced reads.** Every input the computation consumes reaches it through
   an owner that pins it (`PinnedInputClosure`, held listings, the unit read
   port), so the dependency set is the set actually served, not a declared
   guess. ADR 0077's fresh-unit child opens nothing; ADR 0079 mediation serves
   the stdlib and runtime from pinned custody.
2. **Toolchain and environment in the identity.** Interpreter/runtime target,
   flags, constructed environment and the approved unit-module bytes are pin
   coordinates (`target`, `consumer_contract`).
3. **Policy in the identity.** The consumer profile/contract (test policy) is
   folded into `C_*`.
4. **Currentness cheaper than the computation.** Reuse "where it adds value"
   (PTD:89-91): if proving the inputs current costs what the computation costs
   (it re-reads and re-hashes the same bytes), a unit adds a TCB and no saving.
5. **No second tracker** (PTD:37-39): coverage comes from the existing owners
   above, never from a new declared-input list.

Anything failing 1-3 is Unknown coverage and always executes (R1 safety).

## 2. Pipeline inventory against that test

| Pipeline (caller) | 1 enforced reads | 2 toolchain | 3 policy | 4 value | Verdict |
|---|---|---|---|---|---|
| Roadmap acyclicity `P_R` (`check_roadmap_dependencies.py`) | yes (ADR 0077/0079 mediated) | yes | yes (`C_R`) | yes | **closed; reuse wired** (TCL:35) |
| Documentation graph `P_D` (`_documentation_catalog`) | yes (held closure + listings + held link targets, mediated; ADR 0081 items 1-3, 24-27) | yes | yes (`C_D`) | yes: ~1.7 s graph vs stamp-catalog currentness (ADR 0081 :61-77) | **closed; built INACTIVE** |
| Composition `P_C` over `P_R`+`P_D` | participants' bindings only | in-process `C_C` target | `C_C` | yes | **closed; built INACTIVE** |
| `litai project validate` documentation step | same `P_R`/`P_D`/`P_C` | same | same | yes: it pays the same ~2.1 s (ADR 0081 :61-77) | **R3 adoption: implemented here, INACTIVE** |
| Lifecycle driver TCB identity (`driver-review`) | the identity IS a full hash of the declared tree | n/a | n/a | **no**: currentness = rehash of the same bytes | not a unit (no saving; adds TCB) |
| `repository-layout-check` | reads Git index, refs and the whole reachable object graph via the native `git` binary | native `git` | n/a | no: one `ls-files` + `rev-list` | not a unit (native tool owns it; PTD:34) |
| `public-export-check`, `host-path-policy` | Git/tree walks, cheap | native | n/a | no | not a unit |
| Generic Make gates (`run_gates`) | **no**: a recipe reads any file, env, tool, symlink referent (PTD:122-130) | no | no | — | unknown, always execute |
| Python suites (`run_unittest_suite`) | **no** (tests spawn processes, use the filesystem, network, git) | no | no | — | unknown, always execute |
| `installed-e2e`, wheel/install checks, samples | **no** (interpreter, installed closure, host state) | no | no | — | unknown, always execute |
| Standard admitted continuation (`admitted_source_dispatch`) | native-step coverage "can only be unknown" (TCL:97-104; `TestedPinBinding`) | — | — | — | unknown, always rebuild; R2/R4 territory |
| Native build/test (cargo, cmake, npm...) | owned by native tools | — | — | — | **do not wrap** (PTD:34, :89-91) |
| CI cells | — | — | — | — | `release-fresh` dominates (ADR 0081 :112-175): fresh by design |

Result: the pipelines that can be genuinely closed today are exactly the
semantic units already built through the shared owner (`P_R`, `P_D`, `P_C`).
No other pipeline passes tests 1-4 without either (a) a new mediated unit
whose computation is expensive relative to observing its inputs (none was
found among the current gates), or (b) per-test mediation of Python tests,
which fails test 1 for the suite as a whole (section 5 records the precise
future candidate). The remaining R1/R3 value therefore lies in ADOPTING the
closed units wherever their computation is repeated.

## 3. Closure inputs and invalidation rules of the closed units

All three are decided by the ONE owner (`development_evidence._ConsumptionSession`
via `PinDispatchService`) with fresh markers; a SKIP needs a complete verified
signed graph, current trust and an EMPTY production residual gate at the tail.

**`P_R` (coordinate `roadmap-dependencies`, `C_R`).** Closure: the project
definition and release-policy placements, the roadmap queue and goal manifest
documents the unit requests, the bound unit modules and bootstrap (approved
digests), the served stdlib closure and runtime namespace (mediated), target
`T` (platform, runtime, flags, constructed environment). Invalidation: any
change of a served byte, a held listing entry, the runtime identity, `C_R`, the
trust/revocation/validity window, or an open residual => RUN. Mutation during
the run => Unknown, nothing published (existing controls, TCL row 6 item 4).

**`P_D` (coordinate `documentation-graph`, `C_D`).** Closure: every
documentation-root file (bytes; held listings of every directory walked,
INCLUDING ignored files, because `documentation_files` walks the filesystem,
not Git), the agent skill, every link resolution derived from held listings
(held link-target metadata), the served stdlib, the mediated runtime, `C_D`
(unit contract + documentation consumer policy) and `T`. Invalidation: as
`P_R`, plus any entry added/removed/renamed in a held listing or a linked
directory (conservative), a stamp-catalog entry that fails currentness, or a
filesystem not eligible for stamps (only ext4/xfs on a named block device;
anything else RUN).

**`P_C` (coordinate `documentation-authority`, `C_C`).** Closure: the two
participant bindings this operation trusted or published, the shared
coordinates each participant pinned (complete-shared-coverage check), `C_C`
and its in-process target. Invalidation: any participant pin change, a
snapshot mismatch or incompleteness, or `composition-participant-residual`.

## 4. R3 adoption design (implemented in this batch)

- **Standard lifecycle — `litai project validate`.** It pays the same
  documentation semantic step as `documentation-review` on every call. It now
  takes the SAME route decision (`documentation_review_route`): purpose
  resolved and reconciled first (`release-fresh` from argument, environment or
  CI dominates; invalid refuses with `project.operation_purpose_invalid`
  before any validation), composed only for `development` AND a reviewed,
  configured composition profile; otherwise the canonical call with
  byte-identical arguments. New `--purpose` argument; `validate_project(...,
  composed=...)` sets the typed caller context only for that call.
  - Consequence: an invalid `LITAI_OPERATION_PURPOSE` now refuses `litai
    project validate` too (consistent with ADR 0081's rule; previously
    ignored there).
  - Blast radius (ADR 0081 open question 5): extended from one command to
    two explicit commands; every OTHER `validate_project` caller (rebuild,
    generation, initialization, retained readmission) stays canonical, because
    those run inside their own lifecycle owners whose purpose propagation is
    not yet reviewed.
- **Make.** `documentation-check` already routes `P_R`; `documentation-review`
  routes the composition. `release-check` exports `release-fresh` for the
  whole tree (ADR 0081 :140-160), so no release gate can reuse.
- **CI.** Adopts the shared owner in FRESH mode only: the CI signal is
  `release-fresh` (ADR 0081 :124-130). This is the reviewed disposition, not a
  gap.
- **Native.** Not wrapped (PTD:34).

## 5. Precise future candidate (not built; needs its own ADR)

Per-module Python test reuse can only be closed for a "pure test module"
class: a module whose test code and every imported module are approved
extension-free bytes, served under ADR 0079 mediation with no filesystem,
process, network, clock or randomness access, and whose verdict is a
per-module receipt bound to the module bytes, served inputs and the runner
contract. Membership must be PROVEN by mediation (a test that attempts any
unserved read is Unknown and executes), never declared. Not built: it is a new
unit contract and runner owner (ADR scope), and its value is unmeasured.

## 6. Authority boundary (who must act to activate)

| Item | State in source | Who must act, and what |
|---|---|---|
| `REGISTERED_PIN_SHAPES` (`C_D`, `C_C`) | only `C_R` | independent reviewer: approve exact `C_D`/`C_C` contracts and counters, then a maintainer commit registers them |
| `REVIEWED_COMPOSITION_PROFILES` | empty | reviewer + maintainer: add `documentation-authority@1` after source/counter review |
| `REVIEWED_TCB_APPROVALS` | empty | reviewer: produce the canonical approval artifact over the exact TCB bytes |
| `configured_composition_profile` hint | returns None (schema has no field) | maintainer: reviewed schema change of `development-evidence.json` |
| signer instances / development key | none | the OPERATOR creates the ADR 0078 purpose-bound dev key; never an agent; K0 untouched |
| key-purpose gate | closed in source | reviewer decision after the above |
| R2 `development_evidence.py:386` | denied edit | the USER decides |

Until all of that happens every route above is canonical: the adoption is
implemented and controlled, and inactive.

## 7. R6 windows (follow-up to fbfe50e5b)

- **Inputs the closed units actually depend on** are inside their closures:
  ignored files under documentation roots ARE pinned (filesystem walk), the
  stdlib/runtime are served or bound into `T`. Nothing external that `P_R`/`P_D`
  read is outside custody, except the stated residuals (stamp currentness: wall
  clock reset, raw-device writes; ADR 0081 "Residual window").
- **Generic runners and installed-e2e** have no unit dependencies to close:
  they never reuse, so external/ignored inputs can only make an observation
  stale, never a reused verdict wrong. Their precise limit: Git-visible paths
  only; timestamp granularity (a write and its revert inside one filesystem
  timestamp tick of the before-observation are indistinguishable); external
  inputs unobserved. The 20 ms sleep in the controls exists to step past that
  tick; the controls prove those cases only.

## 8. Tests (new, focused)

`tests/critical/test_tc_r13_validate_adoption.py`: canonical by default with
byte-identical arguments; `development` with no reviewed profile is
canonical and reads no hint; TEST-patched reviewed profile + hint passes the
runner; `release-fresh` env/argument and CI dominate; invalid purpose refuses
before validation; `validate_project(composed=...)` sets and resets the typed
context; the parser accepts `--purpose`; the authority sets stay empty.

# TC-R136 plan: TEST-CACHE-001 R1, R3 and R6 on 9367ea874

Branch `work/test-cache-r136` (from tc-wt `work/test-cache-001-consumers` 9367ea874).
New commits only. R2 (`adapters/development_evidence.py:386`) is a standing
denial and is NOT touched, rerouted or reimplemented here. No keys, no K0, no
signer, no approval set, no shape registration.

Citations: `docs/roadmap/pinned-test-dispatch.md` (PTD) rows :84-98 and
:32-46; `TEST-CACHE-001-LOG.md` (TCL) :35, :37, :40, :80-85, :117-122, :323;
ADR 0081 (`docs/decisions/0081-covered-semantic-composition.md`) :85-110,
:623-885.

## R1 and R3: reuse for the remaining reusable pipelines (no code)

The contract allows reuse only with complete, verified input coverage
(PTD:41-46, :84-86: "Unknown or newly discovered dependencies always re-enter
execution"), through the existing owners (PTD:32-39, "do not add a second
dependency tracker"). Inventory of pipelines against that rule:

| Pipeline | Coverage | Reuse permitted by contract today |
|---|---|---|
| Roadmap unit `P_R` (`check_roadmap_dependencies.py` opt-in) | verified (ADR 0077-0079) | already wired (TCL:35) |
| Documentation-graph unit `P_D`, composition `P_C` | verified, built INACTIVE (ADR 0081 items 1-29) | only after review registers `C_D`/`C_C`, fills `REVIEWED_COMPOSITION_PROFILES` / `REVIEWED_TCB_APPROVALS`, and an operator signer exists (ADR 0081 "Activation", "Still required") |
| Generic Make gate plans, Python suites (`run_gates`, `run_unittest_suite`) | unknown by construction (PTD:122-130; withdrawn 80f768b0c) | none: unknown means execute |
| `installed-e2e` | unknown (gate docstring; PTD:166-190) | none |
| Standard `generate --admit --rebuild-after-admit` (`admitted_source_dispatch`) | native-step coverage "can only be unknown" (TCL:97-104) | none: a SKIP would violate R1 |
| Native build/test | owned by native tools (PTD:34, :89-91) | do not wrap |
| CI cells | `release-fresh` dominates (ADR 0081 :112-175) | none by design |

Every pipeline that could legitimately reuse already has its reuse built
through the shared owner; what remains for each is a review/approval or
operator action (shape registration, profile/TCB approval, signer instance),
which this writer must not grant, or a NEW covered unit, which is a new ADR
design (ADR 0081 :873-885 "Rows 1 and 3 still need reuse for other
pipelines"), i.e. a new requirement outside this task. Adding a SKIP to any
unknown-coverage pipeline would be verdict caching beyond the contract.
Therefore R1/R3 get no code here; the hand-back states the blocker per
pipeline. Neither depends on the denied R2 line.

## R6: per-consumer obligations (TCL:117-122, :40, :323; PTD:97-98)

TCL:117-122 names three obligations the Git-scoped guard leaves open: inputs
outside Git, a change reverted during the run, and each consumer's own
mutation story. Per consumer:

1. **Generic gate and Python runners** (`gate_attempts.source_observation`).
   Add a metadata stamp of every Git-visible path (tracked plus untracked
   non-ignored: `git ls-files -z --cached --others --exclude-standard`), each
   `lstat` (type, device, inode, size, mtime_ns, ctime_ns), to the observed
   identity. A change reverted during the run (write then restore, delete then
   recreate) changes mtime/ctime or the inode, so it now fails as
   `changed-during-run`. Any stamp error is `unknown`. Residuals stay stated:
   inputs outside Git and filesystems whose timestamps cannot distinguish two
   writes. These runners still never reuse or clear debt.
2. **`installed-e2e`** (PTD:183-186 "a change reverted during the run, inputs
   outside Git and concurrent consumers stay unqualified (row 6)").
   - Concurrent consumers: one non-waiting cross-process consumer lock on the
     build root's `installed-e2e` workspace (the shared `checkpoint_consumer`);
     a second consumer refuses with 75 before touching the workspace.
   - Reverted change: the same work-tree stamp observation before and after,
     next to the existing HEAD/status facts (stamps use `ls-files`, so the
     final status probe stays the last-but-one fact and HEAD the last).
3. **Canonical documentation catalog** (`project_validation._documentation_catalog`;
   TCL:323 "Canonical `documentation_files` does not pin listings today; that
   is a pre-existing row 6 gap"). After the pinned closure's close recheck,
   re-enumerate the documentation set and refuse (`inputs.closure_changed`)
   if a file was added or removed during validation, so a validated result
   is never reported for a mixed documentation set.
4. **Roadmap and documentation units**: their own story (held closures, close
   rechecks, interruption, competing committers) already exists with controls
   (`test_development_evidence.py` :883, :967, :1001, :1095, :1148;
   `test_documentation_authority_run.py` :475). No change.

## Tests (focused, new only)

New controls in a new module `tests/critical/test_tc_r136_mutation.py`:
reverted tracked edit fails gates; delete+recreate fails; untouched dirty tree
still passes; stamp error is unknown; installed-e2e second consumer refused 75
with the workspace untouched; installed-e2e reverted edit fails; documentation
file added during validation refused; unchanged set passes. `py_compile`,
`ruff check`, `ruff format --check` on changed files. No broad suites.

## Owed after this batch (not done here)

Union re-pin of the lifecycle driver and documentation authority; Codex
review; one focused qualification per batch; native/candidate scope (R6
qual-rem).

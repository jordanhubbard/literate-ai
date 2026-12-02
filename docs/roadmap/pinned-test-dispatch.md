# Pinned test dispatch

- **Status:** active
- **Owning queue item:** [TEST-CACHE-001](active-work.md#test-cache-001-complete-dependency-bound-qualification-reuse)
- **Completion / archival evidence:** pending combined qualification and remaining acceptance
- **Release target:** 1.4.0 under [ADR 0074](../decisions/0074-existing-repository-delivery.md)

## Current behavior and observed gaps

`test_checkpointing.run_gates` and `run_unittest_suite` identify each run with
pins: `_try_framework_pins` binds the framework TCB and documentation authority,
and `_resolve_unittest_pin` includes selected test-source bytes. Those pins are
report coordinates. They do not cover what a gate or test reads, so neither runner
reuses earlier progress, receipts or known-failure annotations. This supersedes
the historical description of both paths as purely name/file based.
The [historical design and queue record](../history/roadmap/pinned-test-dispatch-before-sdlc.md)
remain available; their present-tense implementation claims are not current guidance.

A controlled unmanaged native fixture did expose a narrower fallback defect:
without resolved project authority, a failed run's retry skipped a previously
passing native test after its input changed. Checks now always rerun: neither
project authority, a suite name nor an unchanged test module is a complete
dependency identity.

A real `make -n release-check` also invoked the recursive checkpoint wrapper and
recorded unexecuted subcommands as passing. The branch refuses to record or clear
checkpoint evidence under Make preview, query and touch modes. The regression
uses real Make and includes an ordinary failing run to prove execution still works.
These controlled observations are development evidence, not production incidents
or release attestations.

## One ownership model

Native build tools retain source/object/link dependency semantics. The existing
authority graph supplies reviewed Component, Flavor, skill and framework inputs;
`pinned_test_dispatch` owns scheduling decisions; existing receipt and qualified
release-file owners retain results and artifact bytes. Skills explain the choice
and exceptions. Do not add a second dependency tracker, receipt or mutable tested
flag to save a repeated command.

A content hash establishes identity only for the inputs it covers. Result reuse
also needs the exact ordered check plan, native target and accelerator requirements,
toolchain and dependency closure, declared execution inputs, harness identity,
artifact bytes and applicable policy. Unknown inputs mean rerun. Revalidate
current signatures, trust/revocation and validity periods when consuming evidence;
a previously trusted signature or old platform observation is not permanent approval.

A generated Component remains distinct from an original-source repository.
Generated-source admission events and independent acceptance are retained for the
former. Original/native projects use their existing source and command authorities;
they do not require generation merely to run a native check.

## Artifact reuse before result reuse

The release gate sequence now shares a wheel selected under an exact commit.
`wheel-check` still runs its complete qualification. Successful selection uses the
existing qualified-release-files manifest; competing different bytes cannot replace
it. Later prefix installations snapshot and hash the selected file, check revision,
version and embedded origin, then run their own behavior checks. They expose the
wheel digest in their results. Requalification uses the selected bytes again.
The independent source-install check and native CI installation coverage remain.

This eliminates two repeated source-to-wheel installation builds in the ordinary
release sequence. It does not eliminate dependency setup, installed checks, live
inference or platform runs, and its wall-clock saving has not yet been measured
on a clean full framework candidate. It does not enable pre-CI result reuse.

Generic gate plans and Python suites no longer resume a repair, because their
input coverage is unknown. Preserve the required clean complete release pass
until the result-reuse contract below is qualified and integrated with the
release authority owner. Do not reintroduce a no-op resume or relabel a resume as
a fresh release, and do not bypass final currentness checks.

## Remaining acceptance and historical requirement mapping

- [x] Existing closure-change and cross-pin controls exercise the shared dispatch
      owner (`tests/critical/test_pinned_test_dispatch.py`).
- [x] Real native and Python fixtures reject reuse when project inputs are unknown.
- [x] Real Make preview/query/touch controls cannot create success evidence or clear
      pending repair progress; normal execution still records actual outcomes.
- [x] Two real fixture prefix installations consume identical retained wheel bytes;
      concurrent replacement, changed bytes, wrong origin, stale revision and dirty
      source are refused. The fixture is not a qualified framework distribution.
- [ ] Demonstrate complete dependency coverage for each reusable pipeline, including
      runtime-read inputs, toolchain/environment changes and test-policy changes.
      Unknown or newly discovered dependencies always re-enter execution.
- [ ] Bind composed/integration pipelines to all participants and prove changes to
      any participant invalidate reuse without opening unrelated admitted siblings.
- [ ] Complete native build/test, Standard lifecycle and CI adoption of the shared
      receipt/dispatch owner where it adds value; do not wrap a native build cache
      with a redundant dependency graph.
- [ ] Preserve generated-source admission as the generation trigger. Prove no
      unrelated generated artifact is scheduled without its admission event.
- [ ] Qualify existing committed receipts and packaged SBOM/provenance as exact
      tested-pin evidence, including changed pipeline, revoked trust, expired
      evidence and artifact substitution. A provenance property alone is not proof.
- [ ] Exercise source mutation during execution, interrupted writes and concurrent
      consumers. Protect exact results without accepting a mixed candidate.
- [ ] Distinguish bounded infrastructure retry from assertion failure and flakiness;
      retain every attempt and require a real successful run. No silent retry-to-green.
- [ ] Run the complete installed framework and native platform qualification for
      this candidate. Source/fixture passes alone cannot close this requirement.
- [ ] Measure cold, warm development resume and fresh release paths separately.
      Compare elapsed wall time, actual runner occupancy, duplicate jobs and manual
      intervention; quantify unknown time. Keep existing assurance while reducing
      repeated work before claiming an improvement.

These rows retain the historical closure, no-input-read skip, admission event,
receipt propagation, shared entrypoint, no-op cost, completeness, composition,
concurrent-writer and infrastructure-retry requirements. The no-input-read and
no-op goals are conditional on complete admitted inputs and current trust; they
cannot authorize skipping required currentness or clean release checks.

## Source development progress (2026-11-29)

This is source development evidence from focused managed runs. It is not
installed, worker, platform or CI evidence, and it closes none of the nine rows
above. Independent review rejected the first attempt (`80f768b0c`): a generic
all-files tracker cannot prove coverage of arbitrary runtime inputs. That code and
its bounded-retry runner are withdrawn. All nine rows stay open.

- **Dependency coverage (open).** Slice 1a makes generic gate plans and Python
  suites honest. A Make recipe or Python test can read any file, environment
  variable, tool or symlink referent, and nothing enforces or verifies those
  reads, so their input coverage is unknown, and unknown means execution.
  `run_gates` and `run_unittest_suite` therefore always start at gate or test one.
  They never resume earlier progress, never skip on a stored receipt (even one
  trusted at decision time), and never reuse a known-failure annotation. A pin,
  whether resolved or supplied by the caller, is a report coordinate, not
  coverage.
  - Retained known-failure debt survives every such run, whatever its outcome. A
    success observed under unknown coverage, including a release-evidence run or
    a run whose inputs changed while it ran, never clears an annotation; a
    revalidation request is not a clear. Such outcomes are observations, not
    acceptance of a qualified candidate. Mutation and concurrency protection
    (row 6) is not implemented and remains open; the mixed-input control
    requires only debt retention, so it holds if a future guard refuses the run.
  - The reviewer's six probes in `tests/smoke/test_checkpoint_inputs.py` now pass
    as ordinary tests. The separate `fixed` precondition in the parallel-unittest
    fixture reruns in both declared and unmanaged projects.
  - Cost: diagnostic repair resume is gone for `python-check` and `release-check`.
    Every repair reruns from the start, which lengthens PR cycles.
  - This closes nothing. Reuse needs a real bounded consumer whose reads are
    enforced or verified through existing owners (`projects.PinnedInputClosure`,
    the builder toolchain owners), with its own controls. No such consumer exists.
  - Two reviewed foundations exist and bind nothing. Roadmap queue selection
    reads through an application port (`validate_project_roadmap`) with exact
    parity to the previous adapter. `PinnedInputClosure.pin_absent` records an
    absence only for ENOENT below direct, unchanged directories. ENOTDIR and
    other non-directory ancestors, permission errors, links, non-regular and
    present paths each refuse with a distinct code, never as absence, and it
    revalidates every absence in `require_unchanged`. No gate, dispatch decision
    or result consumes either, and no coverage is bound.
  - `scripts/installed_e2e_gate.py` no longer reuses results. Its source-only
    sentinel ignored the interpreter, toolchain, dependency closure, environment,
    host, test policy and the harness itself, so it could skip inside a fresh
    `release-check`. Every invocation now executes, and the legacy sentinel is
    never read, written or removed. The gate resolves `HEAD` once to a full
    commit, exports that commit, and checks that the export matches. Its
    `installed/e2e` evidence node records the commit and tree and whether
    execution was not started, attempted or completed. It also records the
    source match: `clean` (clean status, with `HEAD` equal to the exported commit
    before and after), `dirty` or `changed-during-run`. A Git failure refuses and
    is never labelled clean. `make release-check` passes
    `--require-clean-source` to its recursive `installed-e2e` and refuses a
    command-line override. Any change observed during a run fails the gate and its
    node.
    - This is execution under unknown coverage, not qualification. The
      before/after observation is not a mutation guard: a change reverted during
      the run, inputs outside Git and concurrent consumers stay unqualified
      (row 6).
    - No release acceptance owner yet checks that a passing `installed/e2e`
      subject equals the release candidate commit; that remains required.
    - Windows wiring (row 8, source only): `installed-e2e` is now the last
      reviewed E4 gate (`WINDOWS_RELEASE_GATES`) and step of
      `scripts/windows_release_gate.py`, and the `windows-gates` CI job runs it
      after the wheel check, each with `--require-clean-source`. No native
      Windows run has exercised it yet.
    - Qualified development reuse still needs a real bounded consumer through the
      shared dispatch owner (rows 1 and 3).
    - Cost: hosted CI never cached `_build`, so it already ran this gate fresh.
      Local `validate`, `bootstrap` and `release-check` now pay one full run
      each time (row 9).
- **Composed pipelines (contract only).** `pin_from_composition` binds every
  participant. `schedule()` computes the affected set as a fixed point over
  composition membership. Permutation controls cover nested, deep and diamond
  compositions, including the reviewer's outer-first probe. No real lifecycle
  consumer builds composition pins yet.
  [ADR 0081](../decisions/0081-covered-semantic-composition.md) proposes the
  first composition of covered participants: the roadmap unit and a new
  documentation-graph unit, reached only through `litai project
  documentation-review`. Review accepted the direction. The graph-core
  extraction, the held listing port and the fresh-only unit are built. Reuse
  is not approved, all six pieces remain required, and it closes nothing.
- **Native, Standard and CI adoption (open).** Only the gate and Python runners
  consult the dispatch service.
- **Generation trigger (contract only).** Only admitted pins and the compositions
  that transitively contain them are scheduled. Real CACHE-007 admission
  evidence is not yet fed into `AdmissionEvent`.
- **Receipt and SBOM provenance (contract only).** Trust covers
  `tested_pin_binding_identity`: the receipt's canonical identity, recomputed
  from every field, plus the ordered plan. A trusted result digest no longer
  admits a different binding. Controls refuse subject, project, revision,
  suite, plan, artifact and SBOM substitution at an unchanged result identity,
  including the reviewer's probe. No package or release consumer calls the
  admission helper yet.
  - A typed `TestedPinBinding` document (`contracts/testing.py`) and an optional
    `tested-pin-binding` receipt evidence kind now exist. The binding names the
    consumer contract and the exact receipt subject it covers, with a typed
    subject correspondence that the consumer must state: `pin` (the subject is
    the tested pin, as for the roadmap unit) or `standard-aggregate-receipt`
    (the subject is the Standard aggregate receipt, which the consumer
    recomputes). There is no global subject rule. The binding also names the
    pin kind, coordinate and ordered plan, project revision,
    every participant pin with its lock, the policy, runner, request and command
    identities, and the artifact and resolved-SBOM sets. Native-step coverage
    can only be `unknown`. Receipts without the evidence stay valid. No policy
    can require it, and no producer emits it or consumer reads it yet. Naming a
    binding identity is not a signature or attestation; the signed producer
    remains open.
- **Trust at decision time (contract only).** `PinDispatchService._decide` skips
  on a stored receipt only when its binding is trusted at decision time. When a
  receipt exists for the exact pin and plan but is not trusted now (expired,
  revoked, unaccepted, or no trust or clock), dispatch invalidates that pin's
  progress marker and schedules every step. It never resumes to an empty
  remainder and never mints a receipt. A receipt that is absent leaves ordinary
  diagnostic marker resume unchanged; that resume is not qualification.
- **Mutation and concurrency (open; limited guard implemented).** The gate and
  Python runners now hold one cross-process consumer lock on their checkpoint
  state for the whole run (`literate_ai.gate_attempts.checkpoint_consumer`); a
  second consumer or a `--reset` refuses with status 75 instead of interleaving
  its writes. A closing source check compares the Git subject (HEAD, status and
  the bytes of every changed or untracked path, read without following links or
  blocking) before and after the run. A change fails the run as
  `changed-during-run`; an observation error is `unknown` and also fails, never
  a match. This guard is Git-scoped: inputs outside Git and a change reverted
  during the run stay unseen, so it is not coverage for any reusable pipeline,
  and the generic runners still never reuse results or clear debt.
- **Infrastructure retry (open; bounded retry implemented).** Only an owning
  producer may classify an attempt as infrastructure, by raising
  `InfrastructureFailure` before any gate work. Today the one producer is the
  Make gate spawn: a transient spawn errno (EAGAIN, ENOMEM, EMFILE, ENFILE,
  ETXTBSY), typed by the evidence ledger as `ProcessSpawnError`. `run_gates`
  retries such an attempt at most once. A gate's exit status is an assertion
  outcome and is never retried. Every attempt is retained in the ledger and in
  `<state>.attempts.jsonl`, bound to the job, the attempt, a fresh runner nonce
  and the producer; exhaustion returns status 75.
- **Source callers (reconciled 2026-11-30).** Parts of this section predate
  current source. A bounded consumer exists for the roadmap unit
  (`scripts/check_roadmap_dependencies.py` opt-in route to
  `run_or_reuse_roadmap_unit`). `litai generate --admit --rebuild-after-admit`
  builds composition pins and real `AdmissionEvent`s
  (`adapters/admitted_source_dispatch.py`), still with no trust, so every node
  rebuilds. Standard and sample-conformance producers emit `TestedPinBinding`,
  and the package/release path re-authenticates it
  (`publication/standard_project.py`, `adapters/release_conformance.py`). None
  of this closes a row.
- **Installed/native qualification and measurement (open).** These need the
  frozen candidate.

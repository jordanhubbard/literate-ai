# Pinned test dispatch

- **Status:** active
- **Owning queue item:** [TEST-CACHE-001](active-work.md#test-cache-001-complete-dependency-bound-qualification-reuse)
- **Completion / archival evidence:** pending combined qualification and remaining acceptance
- **Release target:** 1.4.0 under [ADR 0074](../decisions/0074-existing-repository-delivery.md)

## Current behavior and observed gaps

`test_checkpointing.run_gates` and `run_unittest_suite` already use
`PinDispatchService`. `_try_framework_pins` binds the framework TCB and documentation
authority, and `_resolve_unittest_pin` includes selected test-source bytes. This
supersedes the historical description of both paths as purely name/file based.
The [historical design and queue record](../history/roadmap/pinned-test-dispatch-before-sdlc.md)
remain available; their present-tense implementation claims are not current guidance.

A controlled unmanaged native fixture did expose a narrower fallback defect:
without resolved project authority, a failed run's retry skipped a previously
passing native test after its input changed. The branch now reruns checks when
that authority is unavailable. It preserves diagnostic progress without treating
a suite name or unchanged test module as a complete dependency identity.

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

Repair resumes remain diagnostic. Preserve the required clean complete release
pass until the result-reuse contract below is qualified and integrated with the
release authority owner. Do not optimize a no-op resume by relabeling it as a
fresh release or bypassing final currentness checks.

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
installed, worker, platform or CI evidence, and it ticks none of the rows
above. Commits `80f768b0c` and `50e170eb2` on `work/trk-deps` carry it. On a
clean clone of `50e170eb2`, the managed `make python-check` runner (itself
using the new input coverage) passes 64 tests with no failures or skips:

| Module | Passed |
|---|---|
| `test_checkpoint_inputs` | 13 |
| `test_pinned_test_dispatch` | 6 |
| `test_checkpointed_gates` | 4 |
| `test_checkpointed_unittests` | 3 |
| `test_known_failure_checkpoints` | 3 |
| `test_parallel_unittests` | 19 |
| `test_installed_native_root_qualification_gate` | 16 |

- **Dependency coverage.** Framework gate and Python-suite pins covered only the
  lifecycle-driver TCB, documentation authority and the selected test sources.
  A repair resume could therefore skip a check after a runtime-read helper,
  script, Make recipe, interpreter, distribution, native tool or policy
  variable changed. `src/literate_ai/checkpoint_inputs.py` now folds the
  repository tree into both pins: Git's index plus the bytes and mode of
  every modified, deleted or untracked non-ignored path. It also folds the
  interpreter and platform, the installed distributions, resolved native
  tools, and the driver's declared environment plus `LITAI_*`/`PYTHON*`
  variables. Anything it cannot observe exactly makes the identity unknown,
  and an unknown identity reruns everything. Examples are a missing Git, a
  nested repository, a dirty submodule, or exceeding the limits. Ignored paths
  remain declared derived output and are not inputs. Still open: per-pipeline
  completeness for Component, native and Standard pipelines, which use their
  own owners.
- **Composed pipelines.** `pin_from_composition` binds an integration
  pipeline to every participant's closure identity. Controls show that
  changing any participant reruns the composition. Unrelated siblings stay
  skipped, and their inputs are not opened. Still open: no lifecycle consumer
  builds composition pins yet. The service-stack sample is the intended first
  one.
- **Native, Standard and CI adoption.** No change. Gate and Python runners
  consult the dispatch service. Still open: `litai build`/`test`, the
  Standard lifecycle and CI do not yet consult it.
- **Generation trigger.** Controls show that `schedule()` enqueues only pins
  named by this run's admission events. A composition follows only when one
  of its participants was admitted, and an unknown admission refuses. Still
  open: wiring real CACHE-007 source-admission evidence into `AdmissionEvent`
  values. That wiring belongs to the Standard lifecycle consumer.
- **Receipt and SBOM provenance.** `admit_tested_pin_evidence` admits a
  committed receipt only when all of these hold:
  - it is keyed by the pin and by the current ordered plan;
  - the packaged SBOM property names the same pin;
  - its `package-result` and `resolved-sbom` identities match the observed
    bytes;
  - explicit trust is current at the time of use.

  Controls refuse a changed pipeline, revoked or untrusted evidence, expired
  evidence, a naive time, artifact or SBOM substitution, missing or mismatched
  provenance and missing evidence. Still open: package and release consumers
  do not call it yet.
- **Mutation and concurrency.** Gates and Python suites recompute their pins
  after running. A change means the results span two candidates. Nothing is
  recorded, progress resets and the runner returns 3. Each consumer holds an
  exclusive lock beside its state, so a concurrent consumer is refused with
  status 4 before it runs anything. A truncated state file reuses nothing.
- **Infrastructure retry.** `run_gates` retries a gate only when its producer
  writes a typed `literate-ai/infrastructure-failure@1` record with an
  allowlisted transient code. Retries stay within an explicit budget of 0 to
  3; the default is 0, and the CLI option is `--infrastructure-retries`.
  Every attempt is a separate evidence node, and only an attempt that exits
  zero passes. Assertion and unclassified failures are never retried. Python
  suites never retry. Still open: no gate producer writes the record yet, and
  `release-check` does not opt in.
- **Installed/native qualification and measurement.** These rows need the
  frozen candidate and are not started here.

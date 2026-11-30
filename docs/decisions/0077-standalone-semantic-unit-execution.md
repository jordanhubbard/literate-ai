# ADR 0077: Standalone semantic unit execution

- Status: Accepted for fresh-only observation under the independent
  TEST-CACHE-001 design review (slice S2); grants no reuse authority
- Date: 2026-11-29
- Decision owners: directing user and literate-ai maintainers
- Roadmap: TEST-CACHE-001 in `docs/roadmap/active-work.md`
- Governance: [ADR 0006](0006-significant-feature-request-governance.md)

## Context

TEST-CACHE-001 needs a first semantic unit whose outcome can later be bound to
exact inputs. The candidate is roadmap dependency validation, the first recipe
line of `documentation-check`. Its canonical form runs inside the
`literate_ai` package: importing it runs package `__init__` modules, and its
read selection checks coordinates with `PurePath`, which has platform-native
semantics.

Running the same bytes outside the package is a different execution contract.
A module registered in `sys.modules` under its dotted name, with no parent
package entries, supports `from package.module import name` from another
registered module. A plain `import package.module` fails, and no package
`__init__` runs. This ADR names that contract so it is never described as "the
same gate".

## Decision

Add **standalone semantic unit execution** as a new, separately reviewed
execution contract.

- **Registration.** Unit modules are registered under their canonical dotted
  names. No parent package object is created and no package `__init__` runs.
  Unit modules import one another only with `from X import Y`.
- **Reviewed contract.** `src/literate_ai/contracts/roadmap_unit.py` names the
  exact approved bytes (SHA-256) of each unit module and of the child bootstrap,
  the interpreter flags, the constructed environment, the expected runtime flags
  and the APIs a reviewer confirmed on the PASS path. It is a reviewed record,
  not an analyzer. It never qualifies a new or edited module automatically.
  Served bytes that differ from the approved digests make the unit Unknown.
  The file sits under the lifecycle-driver trusted computing base.
- **Restricted Linux form.** The unit's read selection
  (`application/roadmap_unit.py`) uses POSIX string checks instead of `PurePath`.
  On Linux these equal `PurePosixPath`. The canonical `validate_project_roadmap`
  keeps its `PurePath` platform semantics unchanged. Another platform is Unknown.
  Inputs whose canonical message the unit cannot reproduce exactly are Unknown:
  a non-string coordinate, and a JSON syntax error, because the unit's
  pure-Python decoder may word errors differently from the native decoder.
- **Fresh-only execution.** Each observation runs the unit in a new child process
  of the toolchain's runtime executable. The child has the constructed environment
  only, an empty owned working directory and the flags `-S -s -B -P`. Every
  extension-module import in the child is refused. The parent serves the module
  bytes through `PinnedInputClosure` custody. Roadmap data reaches the unit only
  through its read port. For project files, present coordinates are pinned
  regular files and absent ones are pinned `ENOENT` absences. A symlink, a
  permission error, a non-directory ancestor or a change before close is Unknown.
  Only those roadmap coordinates are held. The framework directory comes from
  one `ProjectConfigurationStore.context` call that is not pinned, snapshotted
  or rechecked, so project authority as a whole is not held.
- **One deadline.** A call has one total time budget on a monotonic clock,
  measured from entry. Runtime discovery and every fresh child run share it.
  Each child gets only the budget that remains, so restarts cannot extend the
  call. An exhausted budget is Unknown.
- **Observation only.** The outcome is compared with the canonical gate. It is
  not coverage, not a marker, not a record, and not signed or trusted. It never
  justifies a skip or reuse. No gate decision reads it. The only entry point is
  the opt-in diagnostic `scripts/observe_roadmap_unit.py`.
- **Fallback.** The canonical in-package gate stays authoritative and is the
  fallback for every Unknown.

## Consequences

Parity tests compare canonical in-package and unit outcomes, codes and messages.
They cover every call the `tests/critical/test_roadmap_dependencies.py` corpus
makes, the repository's roadmap and a set of failing roadmaps. A double run that
agrees is a sanity check, not proof of determinism.

The following are not claimed and remain open:

- The stdlib closure is imported from the runtime's own files. It is not served,
  digested or reviewed per module.
- Native images, startup sources and memory mappings are not held or compared.
- The project context and manifest are not held. The framework directory is
  read once through `ProjectConfigurationStore.context`, and neither it nor the
  manifest bytes or layout shape is pinned or rechecked. This stays a residual
  until S4 binds them through the existing observation and snapshot owners.
- The child is an ordinary process of the invoking user. This is no sandbox.
- Bound coverage, result reuse, markers, records, keys, signing, trust and any
  gate wiring each need a separate reviewed decision.

Editing an approved unit module or the bootstrap makes the unit Unknown until
the contract is re-reviewed and updated with the new bytes.

## Addendum: bound same-child observation (TEST-CACHE-001 S4a)

- Status: observation only under the independent S4 design review; grants no
  reuse authority

`run_bound_roadmap_unit` is a second, separately identified execution of the
same approved unit modules. Its contract (`roadmap_bound_unit_contract_document`)
approves the bound child bootstrap and the execution-subject report that runs
before it, both by digest.

- **Same child.** `PythonToolchain.observed_execution` observes ONE child twice.
  At `ready` the child has written the subject report and waits; the parent
  holds every executable image, verifies the sealed startup archive and compares
  the runtime before it writes the payload. At `result` the parent requires
  unchanged maps, held files and archive before it releases the child, which
  must exit 0 with no stderr. `execution_subject` is the same core with no
  exchange. Every restart's subject must match the first.
- **Served bytes.** Startup sources load from a sealed memfd archive built from
  pinned bytes. After startup the child replaces the path finders: standard
  library modules are served from pinned bytes of the runtime's stdlib
  directory, and each missing module costs one fresh observed child, as a
  missing roadmap read does.
- **Project binding.** Entry is refused inside an open project observation
  pass, manifest declaration scope, atomic writer or role observation, and on
  nested entry. Context and manifest are read through
  `ProjectConfigurationStore` inside `project_observation_pass`, the layout shape
  is pinned (the other authority location absent), the pass closure rechecks
  them, and final local checks repeat them after it closes.
- **Documents.** An observed PASS yields deterministic R/B/M/S/J documents and a
  `documentation-authority` pin for `roadmap-dependencies`.
- **Always Unknown.** The residual gate is open (`CLOSED_BY_CONTRACT` is
  empty) and publication is disabled: no keys, signing, trust, store, index,
  Bound or SKIP. Transient loader activity and unmapped native reads stay
  unobserved; the supported-runtime entry and loader inputs are not bound here.
  The fresh-only unit stays the parity oracle and fallback.

## Addendum: Python toolchain identity v2 (TEST-CACHE-001 correction E)

- Status: identity and record migration only; closes no residual and grants no
  reuse authority

`PythonToolchain.identity` v1 omitted the shared `libpython`, so a toolchain
reselected after a library replacement kept its identity. v2
(`literate-ai/python-toolchain-identity@2`) is the digest of an explicit
document: the v1 launcher, runtime and version facts, the library coverage,
and each held library's path, device, inode, size and digest.

- **Coverage.** `proc-self-maps` when the probe child read its own maps (an
  empty list is then a static runtime); `unobserved` on macOS, Windows or a
  Linux without `/proc`. `unobserved` binds no library and never equals an
  observed identity. Those builds keep working, and v2 claims no shared
  library coverage there. The retained running-interpreter observation reads
  its own maps without a child, within a share of its metadata budget.
- **Custody, by design.** The same bytes on a new inode or at another path are
  another identity and must requalify. A reboot, remount or container that
  renumbers the device also requalifies. This fails closed and never matches
  falsely.
- **Compatibility.** Target, binding and dependency evidence records name the
  schema their digests use (`standard-python-wheel-target@2`,
  `standard-python-dependency-evidence@2`). v1 records stay readable as history.
  Every current decision refuses v1 with `StalePythonToolchainIdentity`
  (requalify). Records without a schema field refuse v1 by mismatch: the v2
  document names its schema, so a v1 digest can never equal it. Nothing
  computes v1 for selection or comparison.
- **Relock and requalification.** No checked-in lock carries a Python
  toolchain identity. Host-local command contracts, tool bindings, closures,
  caches and qualification records under `OBJ_DIR` must be relocked
  (`litai lock`, `litai plan`) and rebuilt. Qualification evidence recorded
  under v1 must be requalified on each platform.
- **Schema-less consumers.** A reviewed retained interpreter plan, a receiver
  contract and a Python build request record the identity without a schema.
  When the recorded value is the retired v1 digest of exactly the live
  toolchain they still refuse, but name the cause:
  `retained.python.interpreter-identity-requalify`,
  `builder.toolchain_identity_requalify`, or a receiver refusal that says
  "re-plan and requalify". Any other value stays a plain mismatch.
- **Platform qualification expectations.** Linux reports `proc-self-maps`: a
  shared build (sparky Homebrew 3.15, setup-python) binds its libpython, and a
  static build (managed 3.11) binds none. macOS and Windows report
  `unobserved` and never claim library coverage. The dependency-evidence
  controls need the pinned pip wheel (`LITAI_TEST_PIP_WHEEL`), or they skip.

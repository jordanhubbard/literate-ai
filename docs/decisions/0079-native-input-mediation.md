# ADR 0079: Same-execution native-input mediation

- Status: Accepted for inactive observation under the independent TEST-CACHE-001
  S4d design review (slices S4d-0 and S4d-1); S4d-2a (incremental child, virtual
  keys, normalized kernel facts, live authority) and S4d-2b (the bound unit's
  same child under mediation) are inactive source under the S4d-2/3 design
  review; grants no reuse authority. S4d item 2 closes the five S1 subject
  residuals for a mediated subject only; `kernel-provided-inputs` stays open
- Date: 2026-11-29
- Decision owners: directing user and literate-ai maintainers
- Roadmap: TEST-CACHE-001 in `docs/roadmap/active-work.md`
- Governance: [ADR 0006](0006-significant-feature-request-governance.md)
- Related: [ADR 0077](0077-standalone-semantic-unit-execution.md)

## Context

The roadmap unit (ADR 0077) runs in an ordinary child process. Observing that
child, through mapped-image snapshots and a finite trace, cannot show which
native files its loader and C library consulted between snapshots, or which
files native code read without mapping them. The S1 residuals
`transient-loader-activity-between-snapshots` and `unmapped-native-file-reads`
therefore stay open, and the consumer stays Unknown.

Closing them needs mediation of the same execution, not more observation. A
seccomp user-notification supervisor that inspects a path and then lets the
kernel continue the call is not mediation: the child can change the path, its
directory descriptors or its memory between the check and the continued call.
An independent negative control also showed that checking only a mapping's
descriptor and inode does not prove which bytes are executable: an anonymous
mapping ignores its descriptor, and a private writable page of an image can be
modified and then re-protected executable while still naming the image's inode.

## Decision

Add **same-execution native-input mediation** as a new, separately reviewed,
sandbox-class owner, Linux aarch64 only.

- **Reviewed policy.** `src/literate_ai/contracts/native_mediation.py` names, by
  number, every system call the kernel may allow (some only under argument
  conditions), every call the supervisor answers, the three it may continue
  after a check, and the named refusals. Every other number, including numbers
  outside the known range, reaches the supervisor's default branch: `ENOSYS` and
  a sticky Unknown. A foreign syscall ABI is killed. The filter is compiled from
  these tables and tested by interpreting it over every number, argument halves,
  sign extension and foreign ABIs.
- **Namespace.** A run sees only reviewed keys: sealed copies of files and
  images, held directories with normalized listings, links, bound absences, and
  reviewed synthetic answers for kernel-state paths. Live kernel state is never
  bound from the host. The kernel never resolves a path the child supplies.
- **Descriptor custody.** An open is answered by opening a new description of
  the held object in the supervisor and injecting it with
  `SECCOMP_IOCTL_NOTIF_ADDFD` and `SECCOMP_ADDFD_FLAG_SEND`. Path-taking calls are
  never continued. Stat, access, readlink, getdents, uname and directory seeks
  are emulated from bound, normalized facts; directory cursors follow the actual
  open file description, so duplicates share a cursor and reopens do not.
- **Executable provenance.** Executable pages come only from a fresh private
  mapping of a sealed image, without `MAP_ANONYMOUS` and without `PROT_WRITE`.
  `mprotect` and `pkey_mprotect` with `PROT_EXEC` are always refused, so no page
  that is or ever was writable or anonymous becomes executable. Aliasing forms
  of `mremap`, `shmat`, `remap_file_pages`, `map_shadow_stack`, `personality`,
  memory-writing controls and `io_uring` are refused. A loader that needs any
  other transition is Unknown until a separate review names its owner and proof.
- **Launch.** A ctypes bootstrap stage, spawned under the existing process-tree
  owner, resets inherited state, installs the filter with
  `NEW_LISTENER|TSYNC|TSYNC_ESRCH|WAIT_KILLABLE_RECV` and executes the sealed
  dynamic loader named by the runtime image's `PT_INTERP`; the loader opens the
  runtime executable through the namespace. The supervisor takes the listener
  with `pidfd_getfd`, continues the stage's exec only after checking the
  descriptor, path, flags and a single task, and checks the child's inherited
  state at its first post-exec notification. Clone is refused, so the child
  stays one task, which the two register-only continued calls rely on.
- **Bounds and one deadline.** Entries, bytes, listings, strings, notifications,
  the journal, directory descriptions, standard streams and `/proc` reads are
  bounded. The caller's one monotonic deadline is checked before and after each
  phase; every exit path kills and reaps the child under the process-tree owner
  and retires every descriptor.
- **Support.** Missing kernel support is Unknown, never an unmediated run.
- **Identity.** A run records the policy identity (tables, compiled filter and
  stage), the namespace identity (content, normalized facts and the namespace
  model version) and the launch identity (mode, loader and executable digests,
  arguments, environment, and standard input's delivery mode, byte size and
  SHA-256 digest, never its raw bytes). Standard input must be exactly `bytes`
  and within its byte bound before it is hashed. Incidental PIDs, descriptors,
  memfd inodes and addresses are excluded.
- **Observation only.** A `MediatedRun` is always Unknown in these slices. It
  changes no gate (S4d item 2 below closes S1 subject residuals of a mediated
  subject only, never `kernel-provided-inputs`), and grants no coverage,
  marker, record, trust, signing, skip or reuse authority. A constructed or
  serialized record is not evidence that a run was mediated.

### S4d-2a: incremental child, virtual keys, kernel facts, live authority

- **Incremental child.** `MediatedChild.launch` starts the same launch and
  returns an owner the caller drives step by step: `read_line` (one logical
  stdout line), `write_frame` (one whole logical stdin frame, `payload` or
  `release`), `close_stdin`, and `finish`. While it waits, the child's
  notifications are answered by the same single-threaded loop; the loop waits
  only for an owned protocol predicate, never a caller callback. `run_mediated`
  is a thin wrapper that delivers one payload and end-of-file.
- **Logical frames and caps.** An exchange binds its ordered frames (kind,
  byte size, SHA-256; never the bytes) and whether end-of-file was delivered,
  as the transcript identity; transport chunking is scheduling and is not
  bound. Frames are strict `bytes`; the cumulative stdin cap and frame count are
  checked before any copy or hash, and stdout and stderr reads never allocate
  more than one byte past their cumulative caps. A zero-byte write, a broken
  pipe, output after the last expected line, an early exit or a missing
  `release` frame refuses the run.
- **One deadline.** `MediationDeadline` carries the caller's original deadline
  and its clock. Every phase (support, launch, each service step, write, read,
  maps probe, finish, re-verification) checks the same object, which can only be
  tightened.
- **Virtual keys.** The owned working directory and the S1b sealed startup
  archive have no stable host path or descriptor number, so they are bound at
  fixed virtual keys (`/.litai-mediated/cwd`,
  `/.litai-mediated/startup-archive.zip`). The owned directory must be a private,
  empty directory of this user; it is served with a constant mode, mtime 0 and
  an empty listing, and `getcwd` (now emulated) answers its virtual key. The
  archive is accepted only as a `SealedStartupArchive`, checked by its owner, and
  served as a new open description of a duplicate of its sealed memfd. Every
  check after either object is taken, the final deadline check included, runs
  under its retirement guard, so a refused bind holds no descriptor. Physical
  custody stays separate from these semantic facts: the held directory's device,
  inode and path are checked at the inherited-state check and at release, and
  every sealed copy is re-read against its digest before the child's
  observation is released. Two fresh owned directories and archive descriptors
  give the same namespace, launch and policy identities.
- **Kernel facts.** `sysinfo` answers one reviewed normalized structure;
  `prlimit64` answers queries of the reviewed resources only, from the values
  the stage set (stack, core, open files), and refuses other resources, changes
  and other processes; fstat of a standard stream answers normalized pipe facts
  (any other FIFO or character device is refused); `uname` serves a normalized
  host name. The uname fields, the reviewed auxiliary-vector values with
  `AT_PLATFORM` read as a bounded string (never its pointer) and the
  `/proc/<pid>/limits` table form the kernel-inputs identity. Process-specific
  auxiliary values (addresses, `AT_RANDOM`) are never bound; an unreviewed
  auxiliary type or `AT_SECURE` is Unknown.
- **Executable history.** Every image key ever mapped executable (the loader at
  exec, then each checked `mmap`) is recorded apart from any snapshot of current
  mappings. A snapshot's executable mappings must be sealed images or `[vdso]`;
  several ranges of one image are one key.
- **Original live authority.** A `MediationAuthority` is the explicit outer
  owner of one bound namespace. `finish(projection=...)` issues a
  `MediationWitness` only for a clean, complete exchange: exit 0, no refusal,
  bootstrap exec and inherited state checked, no unread output, every held
  object re-verified. It records the policy, namespace, launch, kernel-input
  and transcript identities and the caller's canonical subject projection. It
  is live only while its authority is open, in the issuing process and thread,
  and only as the exact registered object; copies are refused and a forged or
  field-copied object, one from another authority, one used after `close` or in
  a forked process is never live. A child's cleanup never closes the namespace.
  Ownership is the binding PID, the very thread object (never a reusable
  thread ident) and a process token replaced in every forked child (so a
  forked descendant holding a recycled PID is not the owner): only that owner
  may close the namespace, adopt it into an authority, close the authority or
  retire a witness. The same calls
  from another thread or a forked process change nothing and return False, and
  the owner's own close retires everything exactly once.

Lifetime, all in one process and thread:

```
MediationAuthority(namespace)         outer owner: namespace + witness registry
|  MediatedChild.launch(...)          child, pipes, pidfd, listener
|  |  read_line / write_frame / ...   logical frames, one tightening deadline
|  |  finish(projection=P)            child reaped, launch handles retired,
|  |                                  sealed objects re-verified
|  '-> MediatedRun + MediationWitness(child, transcript, identities, P)
|  ... caller's later local checks (S1 close, S4a documents) ...
|  ... a later slice's signing would happen here, still inside ...
'- authority.close()                  outermost finally: witnesses retired,
                                      namespace closed; never issues again
```

A witness is evidence for `authority.verify(witness, projection)` only. It
closes no residual, and no residual list, gate or decision reads it in this
slice.

### S4d-2b: the actual bound unit under mediation

- **Reviewed namespace shape.** `runtime_namespace_specs` maps every S4b
  loader input to a namespace key without loosening its binding: `pin` becomes
  a sealed file whose digest must equal the approved one, `pin_absent` and the
  shadow inputs become bound absences, each `held` input takes a reviewed kind
  (`MEDIATED_RUNTIME_NAMESPACES` in `contracts/roadmap_unit.py`; symbolic links
  are bound links whose chains must end at bound images), and `unbound_reads`
  become the policy's reviewed synthetic absences. The reviewed additions are
  what mediated discovery drafts of the actual bound child consulted beyond
  the strace inventory: the link chains' targets, the RPATH and prefix
  directories, and one missing RPATH directory. Discovery stays Unknown; the
  additions are reviewed data, and the S4b runtime identity is unchanged. After
  binding, the runtime executable, each `libpython` and every pinned input must
  carry their approved digests.
- **Same child, mediated.** `PythonToolchain.observed_execution(...,
  mediation=authority, mediation_deadline=deadline)` launches the same child
  through the sealed loader. At ready and at result `/proc/<pid>/exe` must be
  exactly the sealed loader; every executable mapping must be a sealed image of
  the namespace within the supervisor's executable history, and the mappings
  must not change; the runtime image keyed by the toolchain's runtime path must
  carry `runtime_digest` and the `libpython` images must equal
  `shared_runtime_libraries`. Startup modules must come from the sealed archive
  at its virtual key through `zipimporter`; interpreter configuration comes
  from bound absences. The subject's new `mediation` section holds the
  semantic projection (policy, namespace, launch and kernel-input identities,
  the loader, images by key and digest, the history, data mappings by key);
  physical descriptors and memfd inodes are never in it. The witness is issued
  for the subject's observation identity only after a clean finish whose image
  history is still the projected one. The unmediated path is unchanged.
- **Bound unit.** `run_bound_roadmap_unit(..., mediation=True)` selects the S4b
  runtime instead of running the archive-free probe child, pins the startup
  sources at their approved digests, binds the namespace, the owned working
  directory and the archive once under the call's one deadline and clock, and
  holds the `MediationAuthority` until the call's outermost `finally`. The final
  local checks require the final child's witness to be live for its subject
  and every held object to be intact. The S document and the consumer identity
  gain a `mediation` section only when mediated, so unmediated identities are
  unchanged; `kernel-provided-inputs` is added to the open residuals and, in
  this slice, nothing is closed (S4d item 2 below later closes the S1 subject
  residuals of a mediated subject). The unmediated runner is the parity oracle.
- **Kernel semantics.** A path below a bound non-directory is answered from
  bound facts as the kernel would (`ENOTDIR` below a sealed file or the archive,
  `ENOENT` below a bound absence); the subject report's stat of an archived
  module's origin relies on it.

In the bound unit, `run_bound_roadmap_unit(mediation=True)` is the outer owner:
its `MediationAuthority` opens after the archive is sealed, every child's
witness is issued inside it, the project observation pass closes, the final
local checks verify the final witness, the documents are built (a later slice's
signing would happen here), and only then does its outermost `finally` close the
authority, before the archive and the owned directory are released.

### S4d-3a: the shared input projection and producer agreement (spec)

- **Projection.** `mediated_input_projection` is a pure, zero-child function of
  bound facts only. Its canonical document, under domain
  `literate-ai/mediated-input-projection@1`, holds:
  - the policy identity;
  - the bound namespace identity;
  - the exchange-mode launch identity, from the same helpers
    `MediatedChild.launch` uses;
  - the kernel-inputs identity;
  - the reviewed mediated runtime-namespace identity.
- **Kernel facts, from the projecting process.** The kernel-inputs part reads the
  projecting process's own uname, reviewed auxv values and strings, and limits
  table, with two adjustments:
  - the auxv values that describe the executed program (`AUXV_FROM_LOADER_IMAGE`:
    `AT_PHENT`, `AT_PHNUM`, `AT_FLAGS`) are taken from the sealed loader image's
    ELF header, because the child executes the loader directly;
  - the stage's `RESOURCE_LIMITS` replace their limits rows.
- **Producer agreement.** The mediated bound unit computes this projection once,
  after binding and before its first child, under the same authority and
  deadline. Every child must then agree with it at ready, at result and at its
  clean exit, in launch, kernel-input, namespace and policy identity. Any
  difference is Unknown. The projection is recorded in the subject's mediation
  section, the S document and the consumer identity, and is folded into the pin
  as a new role, `mediated-input-projection`, present only when mediated.
- **Profile.** `MEDIATED_CONSUMER_PROFILES` names the one reviewed profile
  (runtime, unit and bound contracts, flags, environment, startup members,
  projection schema). The producer requires its toolchain target to equal the
  profile's contract-derived target.
- **Scope.** This closes nothing. The zero-child consumer (S4d-3b) and every
  residual decision are separate reviews.

### S4d-3b: the zero-child consumer (inactive)

- **Observer.** `MediatedInputObserver` is an S4c `observe` that never runs
  the unit or starts a process.
- **Bootstrap.** It reads the operator-named profile from the held
  configuration (a bootstrap read that grants nothing). It then selects the
  reviewed runtime, holds its files by descriptor at their approved digests,
  and computes the target T, the project observation, the unit and startup
  closures, the sealed archive, the mediated namespace, the projection P and
  the consumer contract C.
- **Full configuration.** It loads the configuration in full, scoped to C and
  T, and requires its identity to equal the bootstrap read.
- **Untrusted hints.** A selection key K computed from these facts finds an
  untrusted, bounded hint naming a candidate pin and plan. The existing index
  entry and its documents are hints too:
  - every document is decoded only after a streaming shape prescan;
  - every closure entry is checked against its owner's count and byte limits,
    and every label against a typed coordinate table, before any read;
  - the producer's data and stdlib coordinates are replayed exactly at their
    recorded digests.
- **Reconstruction.** M, R and B are rebuilt with the producer's own
  constructions and must be byte-equal. All thirteen pin roles are rebuilt and
  the pin must be equal.
- **S.** S, the producer's observed outputs, must carry this consumer's exact
  mediation section, including P. It stays untrusted until the unchanged S4c
  graph verification.
- **Rechecks.** `recheck_subject` is a fresh zero-child rebind that must give
  the same P, plus a re-pin; `require_current` re-observes owned inputs only.
- **Consumer-subject binding (S4d item 3).** A mediated S also carries
  `subject_sections`: exactly the payload the execution-subject identity
  hashes. Before rebuilding the pin, the consumer requires each S field to
  equal its own derivation:
  - the exact key set, `complete` false, a PASS outcome and its own
    mediation section;
  - the startup archive and the runtime report;
  - the served unit modules, exactly the replayed served-stdlib closure, the
    archive modules and `__main__`;
  - built-in and frozen modules within the reviewed inventory of the pinned
    runtime (`contracts/mediated_consumer_inventory.py`, bound to the approved
    libpython digest); a reviewed alias is accepted only with its frozen
    target and its installing stdlib module;
  - residuals: the mediated policy's closed names absent, and
    `open_residuals` exactly derived.
  It also recomputes `subject_observation` from the sections and binds each
  section:
  - exact: flags, environment, bytecode mode, the empty native, startup and
    data sections, the interpreter-configuration absences in its own
    namespace, and the startup archive;
  - equal to the reviewed record of the runtime, which must agree with the
    supported-runtime contract: the runtime facts and the toolchain identity;
  - equal to its own P: the policy, namespace, launch, kernel inputs and
    projection;
  - within its own namespace at the same sealed digest and size: the loader,
    images and history;
  - within the reviewed inventory: the import-system modules.
  Which bounded images and modules the child used, and that it computed R,
  is the child's behaviour, which only the signed S carries. A kernel
  residual removal is accepted only through the validated
  `kernel_inputs_closure` attestation. `consumer-subject-not-observed` closes
  only through the reviewed profile-scoped consumer-input closure (ADR 0078,
  D71), which is folded into the mediated C.
- **Outcomes.** A missing or invalid hint is the existing S4c RUN path. The
  documents carry `consumer-subject-not-observed`, so the production gate
  always misses. The producer writes the hint (ADR 0078) only after an empty
  residual gate, so in production none is written.
- **Proof.** A kernel filter that kills clone, clone3, execve and execveat,
  installed before any selection import, lets the complete signed consumer
  path finish. The same filter kills raw and library spawn controls that
  succeed without it.

### S4d-3 (A6): enforceable bindings of kernel inputs

These turn former kernel inputs into enforced policy facts in the policy
identity. Each is checked in every run.

- **Process identifiers.** `getpid`, `getppid`, `gettid` and `set_tid_address`
  are answered with reviewed constants.
- **getrandom.** It is answered from a reviewed SHA-256 counter stream in call
  order (one task), with flags and per-call size bounded.
- **Address layout.** The stage sets `ADDR_NO_RANDOMIZE` for the owned child
  only, and the inherited-state check requires exactly that personality. Host
  settings are untouched.
- **AT_RANDOM.** At the exec stop (below) the supervisor overwrites the
  child's 16 `AT_RANDOM` bytes with reviewed constants. At ready and at
  result, the S1 mediated branch requires the loader's exported
  `__stack_chk_guard` and `__pointer_chk_guard` to equal the values derived
  from them, which proves the overwrite preceded the loader's security
  initialization. Any other value is Unknown.
- **CPU identity.** The per-CPU `MIDR_EL1` identification registers join the
  kernel-inputs identity.

- **Exec stop (D36).** The stage requests `PTRACE_TRACEME` and stops itself
  with `SIGSTOP` before its filter, so the owner thread that spawned it is its
  only tracer. The owner sets `PTRACE_O_TRACEEXEC`, `TRACESYSGOOD` and
  `EXITKILL`, then continues it without the signal. The continued bootstrap
  `execveat` must report `PTRACE_EVENT_EXEC` for this child. The next stop
  must be the `execveat`'s own syscall-exit stop, classified with
  `PTRACE_GET_SYSCALL_INFO` (exit, value 0), whose instruction pointer is
  `AT_ENTRY`. That shows the loader has run no instruction. At that stop the
  supervisor:
  - walks the initial stack within reviewed bounds;
  - rewrites `AT_SYSINFO_EHDR` to `AT_IGNORE` and writes the `AT_RANDOM`
    bytes, then reads both back;
  - runs `munmap` on the stopped child for every `[vdso]` and `[vvar]` mapping,
    at the first `svc #0` of the sealed loader's executable mapping. Entry and
    exit stops are classified, and the mappings must then equal the previous
    ones minus exactly those;
  - restores and re-reads the saved registers, then detaches without a signal.

  The inherited-state check requires the stop record, `TracerPid 0`, the same
  `AT_RANDOM` pointer and no vDSO mapping. `current_mappings` refuses one too.
  A legacy `SIGTRAP`, any other stop, a notification or exit first, or any
  failed step is Unknown. A host without `PTRACE_TRACEME`, found by the
  support canary, is Unsupported. No host setting changes.
- **Clocks.** Because the loader never learns of the vDSO, libc takes the
  `clock_gettime`, `clock_getres` and `gettimeofday` syscalls. These are now
  `EMULATED`: the n-th read returns a reviewed base plus n times a reviewed
  step. Other clock ids are refused.
- **Counter instructions.** With the vDSO unmapped, the only executable bytes
  are sealed images. `MAPPING_RULES` already rule out anonymous, writable or
  `mprotect`-made executable memory. Each image is scanned in full, at every
  4-aligned offset, when it is first mapped executable: the loader at the
  exec stop, and every other image at its checked `mmap`. Any generic-timer or
  PMU `MRS` (`CNTVCT_EL0`, `CNTPCT_EL0` and the rest) is a fatal Unknown. On
  the pinned host runtime (loader, libc, libm, libpython and every
  `lib-dynload` module), a whole-file scan finds no such word, while the
  host's vDSO has ten.

- **rseq.** It is answered `ENOSYS`. A registered rseq area would carry the
  kernel's current CPU number into the child with no syscall, which is a
  scheduling input. libc treats `ENOSYS` as rseq being unavailable.

- **Timing and scheduling.**
  - **Stdin reads.** Reads and `readv` of descriptor 0 are notified. The
    supervisor writes stdin into the pipe only for a waiting read, and only
    `min(requested, 64 KiB)` bytes of the current frame. The pipe is empty at
    that point, so every read returns exactly that count. It never returns
    bytes of two frames, and never a count that depends on when the caller
    wrote. With no frame pending the read waits. After close it returns end
    of file.
  - **No EAGAIN.** Duplicating stdin is refused, and `fcntl` on it continues
    only for queries. `F_SETFL` and `FIONBIO` are refused, and the stdio
    descriptions must be blocking.
  - **Signals.** The owner stays the child's ptrace tracer after the exec
    stop. It uses `PTRACE_CONT` with no syscall stops, so every signal
    delivery except `SIGKILL` first stops the child for the owner, even an
    ignored signal. `PTRACE_GETSIGINFO` names where the signal came from.
    Only two kinds are delivered: a fault of the child's own instruction, and
    a signal the child sent itself. The child cannot actually send itself one:
    `kill`, `tgkill` and timers are refused. Any other signal is suppressed
    and the run is Unknown, whatever a handler would have done (return,
    `_exit(0)` or `siglongjmp`).
    - A sealed native extension handler that writes the protocol result and
      then `_exit(0)`s, or `siglongjmp`s, is the control. Without the
      classification it passes as a clean run with exit status 0.
    - The former `[vdso]` range is still reserved `PROT_NONE`, so a returning
      handler would fault.
    - Wait statuses are read with `__WALL`, and a stop read before the
      supervisor exists is kept for it, never dropped.
- **Kernel-enforced failures, partly bound.** Overcommit mode,
  `max_map_count`, `MemTotal` and `SwapTotal` join the kernel-inputs identity
  (schema `@3`), and overcommit mode 2 is Unknown. This binds only the
  admission test for an anonymous mapping or `brk` (`__vm_enough_memory`).
  Later fallible kernel allocations inside allowed syscalls stay **unbound
  and open**: pages, VMAs, page tables, and pipe buffers for stdout and
  stderr writes. They can fail under host memory pressure or memory-cgroup
  limits.

- **madvise (D54).** Only advice whose effect on memory content is a
  function of the child's own mappings reaches the kernel
  (`MADVISE_KERNEL_ADVICE`). `MADV_FREE`, whose later reads return the old
  bytes or zeros by host memory pressure, is answered by the supervisor: an
  unaligned start is `EINVAL` and a zero length 0, as the kernel answers; a
  range wholly covered by private anonymous mappings is a no-op success (an
  allowed `MADV_FREE` outcome there); any other shape (unmapped, file-backed,
  shared, overflowing) is refused. Every other advice is refused.
- **futex PI.** The PI commands make the kernel write the caller's real host
  thread id into the futex word, bypassing the emulated `gettid`. Only the
  non-PI commands (`FUTEX_KERNEL_COMMANDS`, with the private and realtime-clock
  flags) reach the kernel; the PI family and any other operation is refused.
- **Supervisor child-memory access (D48).** An answer the supervisor
  cannot write to (or read from) child memory is a sticky Unknown, never a
  plain `EFAULT`: `process_vm_writev` and `process_vm_readv` fault pages in and
  can fail for a valid pointer under host memory pressure.

- **Kernel results (D48).** Every kernel-allowed call that allocates or
  copies to or from child memory (`KERNEL_RESULT_CHECKED`: the memory-map
  calls and brk, the reads and writes, futex, the signal-state calls, ioctl,
  and the descriptor-table calls) is `SECCOMP_RET_TRACE`. With
  `PTRACE_O_TRACESECCOMP` the owner takes its `PTRACE_EVENT_SECCOMP` stop,
  records the call (and, for vectored calls, the requested total, read before
  the call can overwrite its own iovec), resumes to its syscall-exit stop and
  reads the result with `PTRACE_GET_SYSCALL_INFO`. A failure-set errno
  (`KERNEL_RESULT_FAILURES`: `ENOMEM`, `EAGAIN`, `EFAULT`, `EINTR` by rule), a
  restart code, an unmoved brk, a short write, or a short read that does not
  end at the sealed file's end is a sticky Unknown. An executable mmap the
  supervisor continued must appear as a new executable row of its image at
  the next event; a continued stdin read must have drained the pipe before
  the next delivery, end of file and finish. A helper thread waits with
  `waitid(WNOWAIT)` and wakes the service loop; it never reaps or calls
  ptrace. Calls left plain `ALLOW` (close, exit, exit_group, set_robust_list,
  rt_sigreturn, uid/gid queries) neither allocate nor copy a result.
  `UNBOUND_KERNEL_INPUTS` is empty; whether `kernel-provided-inputs` closes is
  a separate review decision, so it stays in `OPEN_RESIDUALS`.

A page fault outside a call that cannot be met is an OOM kill and never a
clean run.

- **Hardware state readable without a syscall (D64/D65 review).**
  `HARDWARE_INPUTS` names each item and its disposition:
  - `RNDR`/`RNDRRS` are refused by the sealed-image scan, like the timer and
    PMU reads; `HWCAP2_RNG` only says the feature exists.
  - The SVE vector length is set by the stage for the exec
    (`PR_SVE_SET_VL` with `ONEXEC`) to `SVE_VECTOR_LENGTH_BYTES`, and the exec
    stop requires it (`NT_ARM_SVE`) when `HWCAP_SVE`.
  - The per-exec random pointer-authentication keys are replaced at the exec
    stop, before the loader's first instruction, by reviewed keys
    (`NT_ARM_PACA_KEYS`, `NT_ARM_PACG_KEYS`), read back.
  - The stage pins the child to the CPUs of one MIDR class
    (`CPU_AFFINITY_RULE`), so the emulated `MIDR_EL1`, the C library's cached
    copy, `CTR_EL0` and `DCZID_EL0` do not depend on scheduling; the
    inherited-state check requires that CPU set.
  - Every MRS of an identification register other than `MIDR_EL1` (all
    `ID_*` registers, `REVIDR_EL1`, `MPIDR_EL1`) is refused by the scan; every
    CPU's MIDR and REVIDR, the affinity class and the boot parameters' digest
    also join the kernel-inputs identity (schema `@4`).
  - Speculative store bypass is per-thread state inherited across exec: the
    stage sets `PR_SPEC_STORE_BYPASS` to `PR_SPEC_DISABLE`, the inherited-state
    check requires a `SPECULATION_STORE_BYPASS_STATES` status, and `MRS SSBS`
    is refused by the scan.
  - SME and MTE hosts are refused at the inherited-state check (Unknown).
  On the review host the native control showed `PACIA`, `PACGA` and
  `MIDR_EL1` differing between two children before this change. `KERNEL_SEMANTICS` names
the exact kernel behaviour each binding relies on, with its control.
`kernel-provided-inputs` remains in `OPEN_RESIDUALS`.

### S4d item 2: the S1 subject residuals of a mediated subject

`MEDIATED_SUBJECT_CLOSURES` (policy data, in the policy identity and so in P,
C and the pin) names each closed residual and its mechanism. They close only
for a subject with a mediation section and no mapped data file, through a run
whose witness was issued (clean exit, no refusal, every held copy re-read).
The unmediated subject keeps every residual; the S4c production gate still
adds its own pending native residuals.

- **unmapped-native-file-reads.** After exec the child holds only stdio 0-2
  (inherited-state check), injected new descriptions of sealed namespace
  copies, held directories with emulated listings, and duplicates; every
  other descriptor-creating call is refused and an unlisted path is refused.
  Every read is of sealed bytes whose digest is in the namespace identity.
- **transient-loader-activity-between-snapshots.** Nothing relies on maps
  snapshots: every open is answered from bound keys, and every executable
  mapping is a CHECKED `mmap` recorded in the executable history, which must
  be unchanged at exit.
- **mapped-image-temporal.** Every executable image is a sealed memfd (write,
  shrink, grow, seal), so mapped bytes cannot change; each copy is re-read at
  release.
- **non-executable-data-mappings.** A data mapping can only map a held sealed
  copy, and the subject requires no data file mapped at either snapshot.
- **bytecode-cache-unobserved.** The subject records `namespace-excluded` only
  when no readable key is a `__pycache__` path or a `.pyc`/`.pyo` file and the
  sealed archive holds only `.py` members; writes are refused, and the unit's
  stdlib is compiled from the pinned payload.

### Reviewed mediated-only closure of kernel-provided-inputs

`KERNEL_INPUTS_CLOSURE` (policy data under
`literate-ai/mediated-kernel-inputs-closure@1`, in the policy identity) is
the only way `kernel-provided-inputs` closes. Every mediated run starts with
it open. `MediationAuthority.closed_residuals(witness, projection)` removes it
only when:

- the witness is live: issued by this authority in its owning process and
  thread, not retired, for exactly this subject's observation identity;
- the witness was issued for a clean, complete exchange: exit 0, no refusal,
  bootstrap exec and inherited state checked, every held object re-verified.
  Every `HARDWARE_INPUTS`, `KERNEL_RESULT_CHECKED` and
  `CONTINUED_RESULT_CHECKS` failure, and every unsupported host feature, is a
  refusal, so such a run has no witness;
- its policy identity is this reviewed policy and it carries the kernel-inputs
  identity and an enforced-profile record, written at `finish` only when the
  exec stop bound `AT_RANDOM`, the vDSO removal, the PAC keys and the SVE
  vector length, the inherited state bound the CPU class and the speculation
  state, no kernel or continued result was left unchecked and stdin was
  drained;
- `UNBOUND_KERNEL_INPUTS` is empty.

The mediated bound unit applies it to the final child's witness when building
its documents. A `MediatedRun`, a subject, a copied, retired or incomplete
witness, another projection or a closed authority close nothing. The
unmediated subject and its required residuals are unchanged. A mediated
observation stays Unknown: publication is disabled, and the S4c production
gate keeps its own pending residuals.

## Consequences

Kernel-provided inputs stay an open, named residual for every run without
the complete witnessed evidence of `KERNEL_INPUTS_CLOSURE`. With the
kernel-result checks every enumerated kernel input is bound, enforced, or
ends the run Unknown (`UNBOUND_KERNEL_INPUTS` is empty). Every mediated result
stays Unknown because publication is disabled.

Launching through the dynamic loader changes `/proc/<pid>/exe` to the sealed
loader. Reconciling that with the S1 and S4a same-child checks, the roadmap
unit's served archive and stdlib, its positive, negative and determinism
controls on the supported runtime, and any residual decision are later slices
(S4d-2 and S4d-3) that need their own review. No identity or path check is
weakened to fit the new launch shape.

# ADR 0079: Same-execution native-input mediation

- Status: Accepted for inactive observation under the independent TEST-CACHE-001
  S4d design review (slices S4d-0 and S4d-1); grants no reuse authority and
  closes no residual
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
  closes no residual, changes no residual list or gate, and grants no coverage,
  marker, record, trust, signing, skip or reuse authority. A constructed or
  serialized record is not evidence that a run was mediated.

## Consequences

Kernel-provided inputs stay an open, named residual: `getrandom`, clocks,
`sysinfo`, the vDSO, the auxiliary vector (hardware capabilities and
`AT_RANDOM`), resource limits and live standard-stream pipe facts. The kernel,
root, LSMs, binfmt handlers and same-uid ancestors that may trace the child are
trusted. The namespace is a model: `..` is accepted only across bound
directories, host intermediate symbolic links are resolved at bind, and stat
facts and listings are normalized.

Launching through the dynamic loader changes `/proc/<pid>/exe` to the sealed
loader. Reconciling that with the S1 and S4a same-child checks, the roadmap
unit's served archive and stdlib, its positive, negative and determinism
controls on the supported runtime, and any residual decision are later slices
(S4d-2 and S4d-3) that need their own review. No identity or path check is
weakened to fit the new launch shape.

# ADR 0082: Closed provider broker for required source intelligence

- Status (current as of batch Q7, 2026-12-01): Proposed, with a PRODUCTION OWNER IMPLEMENTED for Linux
  aarch64 under review.
  - **Linux x86_64:** EVERY native cell has executed through a test-only qualification entry. That includes the P5
    full table, the P4 escape and the real-core-15 P8 rows, in Q3b at `bcb70f6e6`. Q4b at `487d21622` adds the
    contained check under SQLite stage/writer custody; Codex accepted it NARROWLY, as ordinary Case A, dumpable 1.
    The profile stays UNQUALIFIED (`X86_64.qualified` False). Q5 (DEV, aarch64) CLOSED the postlin consumer
    binding at COMPONENT scope only (the dispatch consumer binds the consumed snapshot; Codex). Q6 at `bb9447500`
    runs that binding NATIVELY on x86_64 on the SAME applied P8 database, with a SEPARATE peer process; Codex's
    independent review (78 checks, 0 failures) CLOSES the next-operation CONSUMER gap NARROWLY. This is not
    architecture or release qualification; the flags stay false.
  - **Windows:** the Win32 ports have executed natively, and the output-object component (W9) passes. Output
    authenticity (NT mediation), input confinement (2a is mock-only and still admits Users- and logon-readable
    objects; Q5 adds the UNWIRED design candidate (c)), network confinement and a broker protected from birth are
    BLOCKED or OPEN. Q5 implements broker-created, broker-held bundle custody (UNQUALIFIED, model only). Q7
    adds the 2c NT mediation decision core and debug-loop protocol, 2b refusal at the mediation layer, candidate
    (c) revision 2 and the 2d protected-relaunch plan, all IMPLEMENTED-UNQUALIFIED (mock only, NOT WIRED, no Win32
    ports for the loop). On the REVIEWED launch path, 2d "protected from birth" is INFEASIBLE without elevation, a
    separate account or Microsoft PPL signing (unrelated to the denied K0 release key). 2b has no kernel-enforced
    mechanism under existing authority. See "Batch Q7" and its repair batch.
  - **macOS:** BLOCKED.
  - Each unqualified platform refuses typed before execution (see "Per-platform implementation status" and the Q4
    section). The C2 HOLD is unchanged; ADR 0079 is unchanged. Nothing here is production or release acceptance,
    nothing is a platform waiver, and root must review the exact production source first. Dated batch sections and
    the "Evidence" section below are HISTORICAL records of their own runs.
- Date: 2026-11-30
- Decision owners: directing user and literate-ai maintainers
- Roadmap: PROJECT-LAYOUT-001 C2 (required source intelligence; a release blocker while refused)
- Governance: [ADR 0006](0006-significant-feature-request-governance.md)
- Related: [ADR 0079](0079-native-input-mediation.md) stays UNCHANGED. This ADR does not loosen it,
  reuse its emulations or share its claims.
- Numbering: ADR 0081 is reserved for the TEST-CACHE R2 documentation composition (`fc986319a`,
  `work/test-cache-001-consumers`), although this branch's index ends at 0080. This ADR is 0082.
- Review: Codex's `C2-ADR0082-REVIEW-DECISION.md` approved the DIRECTION only: the hybrid tracer plus
  ADDFD mechanism, and case A to case C under its constraints. There is no production approval. This
  revision closes its required contract items in one batch:
  - the directory namespace and non-empty parity (§4, §5; P9);
  - full fd ingress (§2; P7);
  - the owner custody boundary (§10; P8);
  - the enumerated absence table (§5).

  The platform positives remain open. §12 now carries the x86_64 tables (P10, compiled and checked, not
  executed) and positive design candidates for macOS and Windows. Each of these is release-blocking until
  proven.

## Context

C2 runs the configured CodeGraph provider as the update's own owner step. A same-uid peer, meaning any
other process of the same user, defeated every earlier confinement:

- **Landlock.** It could not exclude foreign children (`c2-landlock-counter`).
- **Owned user and mount namespace.** A peer could `setns` into it and then clear RDONLY or bind a
  host file onto the provider's output (`c2-namespace-remount-counter`,
  `c2-namespace-bind-output-counter`).
- **A read-only host descriptor.** It still permits `fchmod`
  (`codex-c2-readonly-fd-metadata-counter`).

The mediated-provider audit (`C2-MEDIATED-PROVIDER-AUDIT.md`, sha256 `eecdfa11…772e`) showed that the
real provider completes `init`, `status` and `sync` with every data-directory object held as
broker-owned memfds. Codex accepted that as a compatibility direction only: there was no confinement,
and the provider was dumpable. Codex left one critical item open: **output authenticity**. A same-uid
peer can write the output memfd through `/proc/<provider>/fd/N` before shutdown, and SQLite integrity
says nothing about who wrote the bytes.

Four kernel facts decide this design. The proofs observed each of them on the review host.

1. **The ptrace-access gate.** Every peer channel into another process is gated by
   `__ptrace_may_access`:
   - `/proc/<pid>/{fd,mem,maps,ns,root,cwd,environ,map_files}`;
   - `process_vm_readv` and `process_vm_writev`;
   - `pidfd_getfd`;
   - `ptrace` attach and seize.

   A same-uid caller passes the credential check. If the target's mm is not `SUID_DUMP_USER`, the caller
   must hold `CAP_SYS_PTRACE` in `mm->user_ns`. In the initial user namespace an unprivileged peer does
   not hold it, so a **non-dumpable process in the initial user namespace is unreachable**. Yama is not
   involved.
2. **User namespaces give peers the capability.** A user namespace owned by the uid gives every
   same-uid peer full capabilities in it (`cap_capable` owner rule). If `mm->user_ns` is such a
   namespace, non-dumpability protects nothing. This is why the earlier namespace design could not be
   repaired.
3. **The gate is symmetric.** It denies the broker exactly as it denies a peer, even when the broker is
   the provider's parent and its tracer. Reading a non-dumpable provider's path arguments with
   `process_vm_readv` or `/proc/<pid>/mem` is therefore impossible. This is the conflict Codex
   suspected, and P2a shows it.
4. **The tracer's register control is not gated by dumpability.** The tracer can read and set
   registers, change the system call number and skip or re-execute a call regardless of dumpability. The
   tracer relationship cannot be taken over by a peer.

## Decision

Add a **closed provider broker**. It is a new, separately reviewed, confinement-only owner, Linux
aarch64 first. It makes no native-input coverage, reuse, determinism or executable-provenance claim. It
exists so that the configured provider can build the C2 index while never resolving a provider path on
the host, never holding a host object, and never producing an output that a same-uid peer could have
written.

### 1. Case A and case C are separate

- **Case A** is the configured command as is: `shutil.which("codegraph")` resolves to `npm-shim.js`.
  Its chain is:
  1. the kernel's `binfmt_script` resolves `/usr/bin/env`;
  2. `env` resolves `node` through PATH, which is unbound (Linuxbrew v26 here);
  3. node runs `spawnSync` on the bundle's `/bin/sh` launcher;
  4. the launcher runs `dirname`;
  5. the launcher execs the bundled node;
  6. `init` also starts a watchdog node process and runs `git` by name.

  Case A **is never executed by the broker**, for three reasons:
  - The kernel resolves the shebang interpreter and every `PT_INTERP` by path inside `execve`, where
    seccomp cannot mediate it.
  - It is a multi-process chain.
  - Its interpreter is host-dependent.

  Case A is the **identity source only**.
- **Case C** is the narrowed terminal exec. It is derived from case A's resolution:
  1. Resolve the shim's own `node_modules` walk to `@colbymchenry/codegraph-<platform>-<arch>`.
  2. Require the launcher's single `exec` line to equal exactly
     `exec "$DIR/node" --liftoff-only --disable-warning=ExperimentalWarning "$DIR/lib/dist/bin/codegraph.js" "$@"`,
     and require the shebang to be exactly `#!/usr/bin/env node`.
  3. Any other shape refuses with `project.source_intelligence_provider_shape_unsupported`.

  P1 checks the derivation against the configured command's **actual** final `execve`, traced with
  `strace` restricted to execve/execveat in a private fixture:
  - the path and argv are byte-equal;
  - every C2 environment key is equal;
  - the only additions are `CODEGRAPH_HOST_PPID` (from the shim and launcher, for the orphan watchdog)
    and `PWD`.
- **Case C environment.**
  - It keeps C2's `_environment` without PATH. There is no executable search path, so no git and no
    PATH lookups.
  - It adds the reviewed knobs `CODEGRAPH_NO_WATCHDOG=1`, `NODE_DISABLE_COMPILE_CACHE=1` and
    `CODEGRAPH_NO_DOWNLOAD=1`.
  - It sets `CODEGRAPH_HOST_PPID` to the broker's pid, which parity requires and the disabled watchdog
    ignores.
  - It sets `HOME` and `TMPDIR` to virtual keys with nothing behind them.
  - `NODE_OPTIONS` is absent.
- **Bound identity, part of C2's plan-bound provider identity.** It replaces today's
  `sha256(npm-shim.js)`:
  - the case A chain: the shim, `/usr/bin/env`, and the PATH node's path and digest (recorded, never
    run);
  - the launcher text digest;
  - the bundled `node`;
  - the `PT_INTERP` loader;
  - the transitive `DT_NEEDED` closure of node and `codegraph-kernel.node`, resolved through the bound
    `ld.so.cache`;
  - the `lib/` tree digest (sorted path, kind and sha256 rows; 1318 files);
  - `package.json` and its version;
  - the argv and the environment.
- **Executed as sealed.**
  - Each bound host file is read once into a memfd and sealed with
    `WRITE|GROW|SHRINK|SEAL`. Its digest must equal the bound digest before use and again at release.
  - The kernel executes only the sealed loader memfd, through `execveat(fd, "", …, AT_EMPTY_PATH)`.
  - The loader opens node, `ld.so.cache` and every library, and node opens the app tree and dlopens
    `codegraph-kernel.node`, all through the broker namespace.
  - The host files are never opened again. Host changes after binding therefore cannot reach the run;
    they are caught by C2's existing currentness re-check of the binding.
  - In the dumpable control, every executable mapping at the leader's exit is a sealed memfd or
    `[vdso]` (P2).

### 2. Launch: a stage under the broker, then one sealed exec

The broker process B is forked from the owner O, which is non-dumpable for its whole lifetime (§10). B
is therefore **non-dumpable from birth**: the mm flags are copied at fork. In the bounded P3–P7 proofs,
B's parent clears its own flag before forking B. P8 proves the owner boundary itself.

B creates its plumbing: a copy-out pipe (provider to B), a copy-in pipe (B to provider) and stdio pipes.
It then forks the stage, which is broker code that runs before the exec:

1. **Descriptor ingress is closed over the whole descriptor space.** This step proceeds in three
   parts:
   - **Alias-safe moves.** Every capability source (stdio, the two plumbing pipes, the sealed loader
     and the hand-over socket) is first duplicated with `F_DUPFD_CLOEXEC` to a fresh slot above all
     fixed targets, and only then moved to its fixed slot with `dup2`. A source that already occupies
     another target's slot can therefore never be clobbered.
   - **Verified closes with no numeric ceiling.** Every gap between kept slots is closed with
     `close_range(lo, hi, 0)`, the last gap up to `~0U`. Each call must return 0. If `close_range` is
     unavailable or fails, the run refuses with `project.source_intelligence_confinement_unavailable`.
   - **An exact-table witness, read once before any filter.** `/proc/self/fd` must list exactly the
     allowlisted slots plus the listing's own descriptor. Otherwise the run refuses with the same code.

   An earlier proof broker closed only up to 65535. Codex's counter `c2-high-fd-counter` showed that
   an inheritable host fd at 70000 then reached the provider and was written. P7 reproduces that case
   and closes it, without any 0–4095 scan.
2. `PTRACE_TRACEME` and `SIGSTOP`. B sets `TRACESYSGOOD|TRACECLONE|TRACEEXEC|TRACEEXIT|TRACESECCOMP|EXITKILL`.
3. `NO_NEW_PRIVS`, then install **F1** (`NEW_LISTENER`; the policy in §3).
4. Send the listener to B over the socket pair. The stage never keeps the listener, and B gets it
   without `pidfd_getfd`, so no Yama scope is needed.
5. Install **F2**, which refuses `sendmsg`, `recvmsg` and `seccomp` from then on. Stacked filters take
   the strictest result, so the hand-over calls die with the stage.
6. `execveat(loader_memfd, "", argv, envp, AT_EMPTY_PATH)`. B allows this exec once. It checks the
   registers, copies the empty path out and re-executes the call. Every later `execve` or `execveat`
   refuses.

The loader memfd's mode is **0100 (execute-only)**. `would_dump` sets the new mm to `fs.suid_dumpable`
(2 here). The broker then **witnesses** non-dumpability at the exec event, before the loader runs: its
own `open(/proc/<pid>/mem)` must fail `EACCES` and `process_vm_readv` must fail `EPERM`. Otherwise the run
refuses with `project.source_intelligence_confinement_unavailable`. This covers a host with
`fs.suid_dumpable=1`, where an execute-only exec stays dumpable. No sysctl is assumed or changed. No user
namespace is created: per fact 2, it would hand peers the capability.

### 3. Policy: closed and default-deny

F1 compiles from reviewed tables, in the same shape as ADR 0079's tables but with separate contents:

| Class | Calls | Action |
|---|---|---|
| Arch | anything other than aarch64 | `KILL_PROCESS` |
| Kernel-allowed (no path, anonymous objects only) | read/write and their p/v forms, lseek, close, close_range, dup, dup3, fstatfs, fsync, fdatasync, ftruncate, mmap, munmap, mremap, mprotect (JIT, §7), madvise, brk, futex, set_robust_list, rseq, set_tid_address, the id queries, capget, sched_get*, sched_yield, uname, getrandom, clocks and sleeps, signal masks and handlers, exit, exit_group, epoll*, eventfd2, pipe2, ppoll, pselect6, membarrier, sysinfo, getrusage, umask, set/getsockopt, shutdown, wait4, waitid | `ALLOW` |
| Register-checked | `clone` only with exactly the glibc thread flags `0x3d0f00` (else EPERM); `ioctl` TCGETS, FIONBIO, FIOCLEX, FIONCLEX only (else ENOTTY); `fcntl` DUPFD, GETFD, SETFD, GETFL, SETFL, GETLK, SETLK, SETLKW, DUPFD_CLOEXEC, GET_SEALS only (else EINVAL); `prctl` SET_NAME, GET_NAME, GET_DUMPABLE, SET_VMA only; `socketpair` AF_UNIX only; `prlimit64` pid 0 only | ALLOW or ERRNO |
| Refused EPERM | fchmod(at), fchown(at), all xattr forms, utimensat (including futimens), fallocate, flock, socket, bind, listen, accept, connect, sendto, recvfrom, sendmmsg, recvmmsg, ptrace, process_vm_*, kcmp, pidfd_open, pidfd_getfd, pidfd_send_signal, kill, memfd_create, memfd_secret, userfaultfd, open_by_handle_at, name_to_handle_at, setns, unshare, mount family, chroot, pivot_root, symlinkat, linkat, mknodat, statfs, fchdir | ERRNO |
| Refused ENOSYS | clone3 (glibc falls back to the checked clone), io_uring_* (libuv falls back), openat2 | ERRNO |
| Tracer-checked | tgkill, tkill: target in the provider's own thread group only | TRACE |
| NULL-path forms | newfstatat and statx with `args[1] == NULL` AND the cookie in x5. Only the broker's own rewrite produces this (fd-only, kernel ≥ 6.11). A provider-issued NULL-path call goes to TRACE | ALLOW, else EPERM or TRACE |
| **Served descriptor calls** | fstat, getdents64: answered through the fd identity oracle (§4). A directory proxy gets a synthetic stat or a listing; any other fd continues (fstat) or gets ENOTDIR (getdents64) | `TRACE` |
| **Served path calls** | openat, newfstatat, statx, faccessat(2), readlinkat, getcwd, chdir, execve(at), unlinkat, mkdirat, renameat2, truncate | `TRACE` (or `USER_NOTIF` only with the 64-bit cookie in x5, §4) |
| Everything else, including unknown numbers | — | `TRACE` default: ENOSYS and a sticky refusal |

F2 refuses `sendmsg`, `recvmsg` and `seccomp`. There is no network: `socket`, `connect` and `sendto` are
refused, so telemetry cannot leave.

### 4. Path mediation: no continued path call

ADR 0079 reads path strings with `process_vm_readv`. That is impossible here (fact 3), so the broker,
as tracer, **makes the stopped provider thread copy its own argument**:

- **Copy-out.** At the `PTRACE_EVENT_SECCOMP` stop of a served call, B saves the registers and turns
  the call into `write(copy_out, ptr, len)`, where `len` runs to the end of the page. It resumes to the
  syscall-exit stop and reads exactly the returned count from its pipe. The pipe drops a partial page,
  so B copies page by page until NUL. If there is no NUL within 4096 bytes the answer is
  `ENAMETOOLONG`; a fault is `EFAULT`.
- **The original call never runs.** After the copy B answers it in one of these ways:
  - **errno or value:** at the exit stop, restore the saved registers with x0 set to the answer;
  - **memory answer** (stat, statx, readlink, getcwd): rewind the pc by 4 into an injected
    `read(copy_in, buf, n)` of bytes B wrote first, then report the call's own return value;
  - **descriptor answer:** rewind with x5 set to a per-run 64-bit **cookie**. F1 routes the
    re-executed call to `USER_NOTIF`. B checks the notifying tid, number, args and cookie, and answers
    with `SECCOMP_IOCTL_NOTIF_ADDFD|SEND`: a new open description of the namespace object, with the
    requested access. At the exit stop it restores x5, so the cookie never reaches provider code. A
    cookie notification without B's pending state is a sticky refusal;
  - **fd-only rewrite:** a `""` + `AT_EMPTY_PATH` stat becomes the NULL-path form, a register rewrite
    with no string.
- **One injection in flight.** Only one injection may be in flight on the plumbing pipes. B holds
  every other thread's seccomp stop until the injection completes. The `init` diagnostic found this
  race in the proof broker, and the rule is now a contract obligation. A count mismatch on a pipe (the
  provider writing into its own plumbing) is a sticky refusal, never a reinterpretation.
- **The fd identity oracle.** It is register-only and uses no provider scratch memory. It applies to a
  `dirfd` other than `AT_FDCWD`, to `fstat` or `""`+`AT_EMPTY_PATH` stats, and to `getdents64`. B
  injects, in order:
  1. `fcntl(fd, F_GET_SEALS)`:
     - EBADF answers EBADF;
     - any seal set other than the directory-proxy class `SEAL|SHRINK|GROW|WRITE|FUTURE_WRITE` means
       "not a directory proxy". Inputs carry `0xF`; outputs, created without `MFD_ALLOW_SEALING`, carry
       `0x1`; pipes answer EINVAL;
  2. `lseek(fd, 0, SEEK_CUR)`, which reads the description's cursor;
  3. `lseek(fd, 0, SEEK_END)`, whose result is the proxy's unique sealed sparse size. That size names
     the directory key;
  4. `lseek(fd, cursor, SEEK_SET)`, which restores the cursor.

  Any inconsistency is a sticky refusal: a negative result, a restore that is not exact, or an unknown
  size.

  Stale or reused descriptor numbers cannot be misattributed, for two reasons:
  - identity is read from the object at the moment of the call, never from a broker-side fd-number
    table;
  - the provider cannot add seals, because `F_ADD_SEALS` is outside the fcntl allowlist.

  A race through dup, close or a concurrent cursor change between injections can come only from the
  provider's own threads. Those threads cannot be held at a kernel-allowed call, so such a race is
  provider self-confusion. It is detected as an inconsistency where it is observable, and it never
  reaches a host object.
- **`getdents64`** packs `linux_dirent64` records from the bound listing, starting at the description's
  cursor (the entry index), up to `count`. It returns EINVAL if the first record does not fit. It
  copies the records in, then advances the cursor with an injected `lseek`. Duplicates share the cursor
  through the kernel description; reopens do not. Every entry and byte is charged against the run's
  listing bounds (`listing_bound`, a sticky refusal).

Because B never resolves a provider-supplied string on the host, racing the provider's path memory
changes at most WHICH namespace object is served, and the provider is non-dumpable, so a peer cannot race
it at all.

### 5. Namespace

- **Inputs** are the sealed copies of §1, plus sealed copies of the plan's source snapshot taken with
  C2's existing inventory and race checks. Any write-intent open of an input is `EACCES` or `EROFS`.
- **Outputs** live only under the data directory `<project>/litai`. The objects are `codegraph.db`,
  `-wal`, `-shm`, `-journal`, `codegraph.lock` and `.gitignore`. Each is an **unsealed memfd** that only
  B created. Every open is a new description of the same inode, so SQLite's inode-keyed locks stay
  coherent. Stat answers report the memfd's own inode, so SQLite does not see the database as moved.
  `unlink` of an output removes it from the table. `O_EXCL` and `O_TRUNC` are emulated. `mkdir` of the
  data directory answers `EEXIST`.
- **Directories.** Each directory key of the finite sealed snapshot has one anonymous **directory
  proxy**: a memfd of unique sealed sparse size, carrying the directory seal class. It is never a host
  object and never writable.
  - An open of a directory key (read-only; write intent or `O_CREAT` gives EISDIR) is answered by ADDFD
    with a NEW description, which has its own cursor.
  - `O_DIRECTORY` on a file gives ENOTDIR.
  - `stat` and `fstat` of a proxy give a synthetic directory stat.
  - `getdents64` gives the bound listing: `.`, `..`, then sorted children with `d_type` and stable
    synthetic inodes. The data directory's listing includes the outputs currently present.
  - Relative calls resolve through the oracle.
  - Known divergence: `read` or `mmap` of a proxy returns zeros instead of EISDIR. That is provider
    self-confusion only.
  - There is no pathname backdoor and no writable host directory proxy. Foreign and application data
    are never touched, because the snapshot is a sealed copy.
- **Absence.** Below a namespace **root** (the project, the bundle, the bound library directory, and
  the virtual `HOME` and `TMPDIR`), an unbound key is **snapshot absence**, `ENOENT`. Outside every
  root, only the reviewed, enumerated `KERNEL_VIEW_ABSENT` table answers `ENOENT`:
  - `/proc/self/{maps,cgroup,exe}`, `/proc/{meminfo,stat,version,version_signature}`,
    `/proc/sys/vm/overcommit_memory`;
  - `/sys/devices/system/cpu/online`, `/sys/fs/cgroup/memory.max`,
    `/sys/fs/cgroup/memory/memory.limit_in_bytes`;
  - `/dev/null`, `/dev/urandom`, `/etc/ld.so.preload`, `/etc/localtime`, `/etc/ssl/openssl.cnf`,
    `/usr/share/zoneinfo`.

  Every other path is an **unreviewed path**, a sticky refusal: an unexpected provider requirement
  refuses, or the reviewed table is extended by review, and never falls through to the host. The table,
  the roots and the synthetic links are bound into the **namespace identity**, which is part of the run
  identity. The table was enumerated from the actual provider runs (P2, P2b, P9). It makes no
  native-input-coverage claim.
- **Synthetic answers** come only from a reviewed table, for example `/proc/self/exe` → `/cg/node`.
- **Discarded:** `.gitignore`, the sidecars, the lock and any other output. Only `codegraph.db` can be
  published.

### 6. FD authority table

The provider holds only these descriptor classes. There is **never a host object**.

| Class | Created by | Writes, truncate, shared-writable mmap | POSIX locks | Metadata (fchmod, fchown, xattr, futimens, fallocate, FS_IOC_SETFLAGS, flock, OFD) |
|---|---|---|---|---|
| stdio pipes | B | write only to 1 and 2 | n/a | refused |
| copy-out and copy-in pipes | B | plumbing only | n/a | refused |
| sealed inputs | ADDFD of a read-only description | refused: `EBADF`, `EINVAL`, or seal `EPERM` | allowed, harmless on an anonymous inode | refused |
| output memfds | ADDFD | allowed | allowed (F_SETLK, F_SETLKW, F_GETLK) | refused |
| kernel-internal (pipe2, eventfd, epoll, AF_UNIX socketpair) | provider | own objects | n/a | refused |

Import is refused: `SCM_RIGHTS` (both sendmsg and recvmsg), `pidfd_getfd`, `pidfd_open`, `open_by_handle_at`
and `memfd_create`. Inherited descriptors cannot enter, by §2 step 1. P5 counts every row, and the host
fixture's bytes, mode, mtime and xattrs are unchanged. P7 covers inherited host fds at 70000, at
`RLIMIT_NOFILE-1` and on a fixed capability slot.

### 7. Threads, JIT and signals

- **One process.** Threads come only through the checked `clone`, and each thread is auto-traced
  (`TRACECLONE`). Any non-thread clone is `EPERM`, clone3 is `ENOSYS`, and there is no exec after the
  launch.
- **JIT is allowed.** `--jitless` fails (WebAssembly is required), so anonymous `PROT_EXEC`
  transitions are permitted. This is safe for confinement because the filter applies to every syscall,
  whatever code issued it. It is also a **scope limit**: there is no executable-provenance claim, which
  is exactly why ADR 0079 stays separate.
- **Signals.** B is the tracer, so every signal stops the provider first. Only two kinds are delivered:
  kernel-generated signals and signals from the provider's own thread group. A signal from any other
  process makes the run **refused** (`project.source_intelligence_provider_refused`), whatever a handler
  would have done. This closes node's SIGUSR1 inspector trigger, among others. A peer can still
  SIGKILL the provider, which is denial of service and never acceptance.

### 8. Owned shutdown before any output read

These are the steps, in order. The output is read only after all of them succeed.

1. B holds a pidfd for the provider leader.
2. One monotonic deadline is enforced by `pidfd_send_signal(SIGKILL)`, and `EXITKILL` covers B's own
   death.
3. B reaps the leader. The leader zombie is reported only after the last thread, so the reap means the
   thread group is gone.
4. The pidfd is readable.
5. The F1 listener reports **POLLHUP**, the kernel witness that no task still references the filter.
   This covers threads and any escaped child, because the filter is inherited.

Only then does B read an output memfd, and only if the exit status is 0 and nothing is sticky. Then B
retires the listener, the pidfd and every memfd exactly once. P4 shows three cases:

- A leader that exits early while a thread keeps writing gives POLLHUP only after the tail, and the read
  holds the final write.
- With a test-only permissive clone, an escaped process keeps the witness absent. The run refuses with
  `project.source_intelligence_shutdown_unwitnessed` and the output is never read, although the escaped
  process does write later.
- A hang ends at the deadline with a refusal.

### 9. Output authenticity (the critical item)

**Claim.** The bytes the owner accepts are bytes that only the provider wrote, given three conditions:

- B is non-dumpable from birth and the provider is non-dumpable from its exec (the exec-stop witness);
- neither runs in a user namespace;
- the peer lacks `CAP_SYS_PTRACE` in the initial user namespace.

**Why.** A same-uid peer could reach the output in three places, and each needs a ptrace-access check
that fails (fact 1):

- through the provider's descriptors (`/proc/P/fd`, `pidfd_getfd`) or memory (`mem`,
  `process_vm_writev`, ptrace);
- through B's descriptors or memory;
- through the inode itself, which has no path, no link and no other holder.

The broker reads paths without that access through register-level self-copy (§4).

**Counter (P3).** The same harness runs in two settings against a real peer process that is neither an
ancestor nor a descendant:

- **Dumpable control:** the peer writes the marker through `/proc/P/fd/3` and through `/proc/B/fd/12`.
  Shutdown is clean and the owner accepts the foreign bytes.
- **Protected:** all 300 attempts are denied (156 `EACCES`, 144 `EPERM`): fd, mem, ns, root, cwd,
  map_files, environ, `process_vm_writev`, `PTRACE_SEIZE` and `pidfd_getfd`, on both P and B. The
  accepted digest equals the provider's own 4096 bytes.
- **Foreign signal:** the run refuses.

**SQLite integrity is not part of authenticity.** It stays a separate health check in `_seal_held`.

### 10. The owner custody boundary and canonical publication

Codex reproduced the gap this section closes (`c2-owner-fd-counter`). A same-uid sibling reopens a
**dumpable** owner's held, writable stage descriptor through `/proc/<owner>/fd`, even under Yama 1,
because this is a PTRACE_MODE_READ check. The acceptance pipe is reopenable the same way, so a returned
digest is no independent authority. Protecting P and B alone therefore proves nothing about the
accepted bytes.

**Boundary.** The update owner process O must satisfy all of the following:

- it is in the initial user namespace;
- it is **non-dumpable for its whole lifetime, from before any C2 custody handle exists**: the core-15
  stage and area descriptors, the held output file, the data-directory parents, B's pipes and B itself;
- it stays non-dumpable through canonical publication, the linearization read and the journal commit.

**How the owner becomes non-dumpable.** At the entry of an update that includes the required
source-intelligence step, before opening any project object, the CLI **re-execs itself** with
`execveat` of a sealed, execute-only (0100) memfd copy of its interpreter's `PT_INTERP` loader. The argv
is `[loader, sys.executable, <original argv>]`.

- The result is a FRESH mm that `would_dump` makes non-dumpable.
- The venv semantics are unchanged: `sys.executable`, `sys.prefix` and dependencies were verified, and
  `PR_GET_DUMPABLE` is 2.
- Every descriptor other than stdio is closed or CLOEXEC before the re-exec, so no pre-existing object
  handle is carried into custody.
- O checks `PR_GET_DUMPABLE != 1`. Otherwise it refuses
  `project.source_intelligence_confinement_unavailable` before any custody exists.
- **Dumpability is never restored.** Toggling it late is not claimed to revoke anything.
- B is forked from O and inherits non-dumpability. P is non-dumpable from its own exec-only exec (§2).

**Pre-existing handles.**

- A peer's `/proc/<pid>/mem` handle opened before the re-exec refers to the OLD mm: a write through it
  after the exec writes 0 bytes (P8). This holds even when the peer holds a Yama ptracer exception that
  persists across the exec.
- A peer's pidfd gives nothing, because `pidfd_getfd` needs attach.
- Descriptors that peers hold on host objects are host-path access, covered below.
- Root and `CAP_SYS_PTRACE` holders are out of scope.

**The path channel.** It remains, honestly. The core-15 stage, a 0700 directory owned by the uid,
excludes other users but **not** a same-uid peer. A peer can always write the staged or published inode
**by path**. Non-dumpability cannot change that, and no same-uid mechanism can. Authenticity is
therefore defined at a **linearization point** inside the canonical publication, and core-15 custody is
kept intact:

1. B computes the acceptance digest after §8, in non-dumpable memory: copy out the memfd, then
   `_seal_held`.
2. B hands the sealed bytes and the digest to O over a pipe only the two hold.
3. O writes the bytes with C2's `_write_held_file` into the area created by core-15's
   `hold_witnessed_staging` (parents from `create_witnessed_directory`). It keeps a held descriptor of
   that exact inode.
4. O verifies the content against the digest **before** publication, as an early refusal.
5. O publishes through the existing journaled no-replace publication bound to the recorded parent
   nodes.
6. **Linearization:** after the publication step and BEFORE the journal's commit record, O re-reads the
   published inode through its held descriptor. It requires the digest to equal B's, and the published
   name to still be that inode.

**Outcomes.**

- **Mismatch** gives `project.source_intelligence_output_unauthentic`, and the canonical core-15
  compensation restores the pre-image. In P8 the pre-image is absence, and exactly the held published
  node is removed.
- **Changes after the linearization point** are post-publication mutations of a host file. They are
  exactly like any other published repository file: **not prevented**, and detected by C2's existing
  currentness check (the database identity bound in the plan). P8 shows the detection.

**What this does not change.** Nothing here weakens core-15:

- witnessed staging, held parents, no-replace and the journal are unchanged;
- the verification is added at the end;
- the core-15 helpers used in P8 are the real ones.

An O_TMPFILE-plus-`linkat` publication would remove the pre-publication path window entirely. It
changes the canonical publication form, so it is left as open question 2 rather than assumed.

`_make_held_directory`, the shadow and scratch directories, `_ISOLATION_WRAPPER`, `_isolation_preexec`
and the user and mount namespace are **retired**: the broker needs no host scratch.

### 11. Support and typed refusals (interim safety only)

A disposable child probes support by actually exercising each feature:

- the architecture;
- `SECCOMP_GET_ACTION_AVAIL` for USER_NOTIF and TRACE;
- installing a `NEW_LISTENER` filter;
- the `NOTIF_ADDFD` ioctl (an unknown id answers ENOENT);
- NULL-path statx;
- and, at launch, the non-dumpability witness.

Any missing feature refuses **before any stage is forked** with
`project.source_intelligence_confinement_unavailable`, naming the missing feature (P6 simulates USER_NOTIF
and ADDFD absence). That refusal is interim safety. It is not the required-provider feature and does
not lift the release blocker.

The other refusal codes are:

- `project.source_intelligence_provider_shape_unsupported`;
- `project.source_intelligence_provider_refused` (non-zero exit, sticky, foreign signal, deadline);
- `project.source_intelligence_shutdown_unwitnessed`;
- the existing `command_changed` when a binding re-check differs.

### 12. Platforms

Every platform below carries the SAME positive requirement as Linux aarch64: the configured provider builds the
index, and only provider-written bytes are accepted. A typed refusal is interim safety on every platform and
is **release-blocking** until that platform's positive is proven. It is never completion.

- **Linux aarch64.** This is the only platform with executed proofs (P0–P9).
- **Linux x86_64.** The reviewed tables now exist as data (P10). They cover:
  - syscall numbers resolved through libseccomp 2.5.5 `SCMP_ARCH_X86_64`, with every name resolving;
  - the legacy path calls (`open`, `creat`, `stat`, `lstat`, `access`, `readlink`, `mkdir`, `rmdir`, `unlink`,
    `rename`, `renameat`), which are SERVED like their `*at` forms and never continued;
  - `fork`, `vfork`, the `*chmod`/`*chown`/`link`/`symlink`/`mknod`/`utime*` legacy forms and `iopl`, `ioperm`
    and `modify_ldt`, which are EPERM;
  - the old `getdents`, which is ENOSYS;
  - `arch_prctl`, register-checked to `ARCH_SET_FS` and `ARCH_GET_FS` only;
  - a KILL for the x32 ABI bit and for every foreign arch.

  The register conventions are: `orig_rax` holds the number, `rax` the result, the arguments are rdi, rsi,
  rdx, r10, r8 and r9, the cookie is in r9 (`args[5]`), and a rewind is `rip -= 2`.

  P10 compiles the F1, and an exhaustive interpreter checks it: 2373 rows, 0 mismatches. The same
  interpreter, run against the LIVE aarch64 F1, matches the expectation model. **Not executed.** No x86_64
  host is authorized here, so the x86_64 positive (P2–P9 on x86_64) stays unmet.
  The PRODUCTION profile (`source_intelligence_arch.X86_64`, binding and protected owner) now implements these
  tables and conventions; see "Per-platform implementation status". It is compiled and unit-tested only, and
  it refuses typed before execution.
- **macOS: positive design candidate, unproven, release-blocking.** The mechanism is a launcher-applied
  deny-default Seatbelt profile (`sandbox_init`):
  - file reads only on a per-run private copy of the snapshot and of the bound bundle;
  - file writes only in a per-run output directory;
  - no `process-fork` or `process-exec` after launch, no network, no Mach lookups beyond a reviewed list.

  Identity binds the bundle's sealed copies and code signatures. Shutdown uses `kqueue` `EVFILT_PROC` plus
  a process-group census.

  **The unresolved positive-authenticity problem.** macOS has no memfd or anonymous file a same-uid peer
  cannot reach. Hardened runtime without `get-task-allow` blocks `task_for_pid` by same-uid peers, so
  memory is protected, but the output FILE stays writable by path. Authenticity therefore needs a
  different principal for the output store (a dedicated-user helper), or a proven OS-mediated container
  protection (App Sandbox container under TCC app-data protection). Either one has to be proven against a
  same-uid peer counter like P3/P8 before any claim is made. Until then, typed refusal is the only behaviour.
- **Windows: positive design candidate, unproven, release-blocking.** The mechanism has four parts:
  - **Confinement:** the provider runs in an AppContainer, or under a restricted, low-integrity token, inside
    a Job object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, an active-process limit, UI restrictions).
  - **Inputs:** sealed copies in a per-run directory, with an ACL granting only the AppContainer SID read.
  - **Outputs:** in a per-run directory that the AppContainer SID can write.
  - **Shutdown:** the job's completion port reports zero active processes before any output is read.

  **The unresolved positive-authenticity problem.** A same-user, medium-integrity peer can still open the
  output files, and it holds `WRITE_DAC` on objects it owns. A medium-integrity peer is not stopped by a
  low-integrity label on the provider's process either. As on macOS, authenticity needs a different
  principal or a proven OS mechanism, plus the same peer counters. Until then, typed refusal is the only
  behaviour.

### 13. Run identity

A run records:

- the policy identity (F1 and F2 tables and their compiled bytes);
- the binding identity (§1);
- the namespace identity (input digests, output names, synthetic table);
- the launch identity (argv, environment, loader digest and mode);
- the support probe;
- the witness facts (non-dumpable, POLLHUP, exit status);
- the acceptance digest.

Pids, descriptors, inodes, the cookie and addresses are excluded. A constructed record is never
evidence that a run happened.

## Production status

Codex's final harness review (`C2-ADR0082-FINAL-HARNESS-REVIEW.md`) directed the Linux aarch64 production
owner and canonical-owner integration. It is implemented on `work/project-layout-001-content-c2`
(`pl-content-wt-c2`) as the update's own reviewed owner step. The proof harness was NOT copied; the
production modules were written fresh:

- `src/literate_ai/source_intelligence_broker.py`: policy tables and F1/F2, the support probe, sealed inputs,
  the namespace and its per-parent index, the tracer and the shutdown witness;
- `src/literate_ai/source_intelligence_binding.py`: case A to case C derivation (§1);
- `src/literate_ai/protected_owner.py`: the protected update-owner entry (§10);
- `project_source_index.py` (`build_staged`, `_seal_bytes`, `read_finite`) and the source-intelligence step
  (linearization, one deadline, protected-owner precondition).

The refuted user and mount namespace isolation, the shadow project and the host scratch are RETIRED.

**Repairs from the final review, each with its control:**

1. **Bounded copy-in.** The broker's copy-in end is non-blocking. Each chunk is at most the pipe's CURRENT
   free capacity, and the provider's read is injected for exactly the bytes queued, so neither side blocks.
   Every chunk is charged to the original deadline, and sizes are not narrowed. Control: a real pipe at
   exactly 65536 capacity with 65537 bytes transfers in two scheduled chunks; 1 MiB, 8 MiB+3 and a
   capacity change to 4096 mid-transfer also pass (`CopyInTransferTests`). Codex replay CLOSED at broker
   `2a0424a8`.
2. **Re-entry validation.** Every permitted re-entry of a rewound call, whether at the seccomp stop or at
   the syscall-entry stop, must equal the pending original exactly: the number, all six arguments, the task
   and the instruction pointer. Anything else sets the number to -1 and kills the provider, with no
   `PT_CONT`. The ADDFD notification check also compares the instruction pointer and the architecture.
   Control: pending fstat, observed openat (`ReentryValidationTests`). Codex replay CLOSED at `2a0424a8`.
3. **One original deadline.** `Deadline` is created once in the step's apply, BEFORE the applied
   re-binding. The SAME object reaches the binding reads, the seal, the support probe, the stage hand-over,
   every command, copy-in chunk, notification wait and shutdown witness, the currentness checks, the
   publication and the linearization and commit checks. There are no fixed poll extensions and no separate
   shutdown budgets. Expiry is `project.source_intelligence_command_timeout`, distinct from
   unsupported-before-execution, with no fallback and no retry. Controls: `DeadlineTests` and
   `DeadlinePlumbingTests` (the same object inside the apply-owner interval; expiry during the applied
   re-binding gives a typed timeout and exact compensation). The binding budget is a per-operation
   `ContextVar`. Codex closed the overlap and caller-plumbing counters.
4. **Immutable inputs and the protected owner.**
   - `litai update --apply` re-execs at the process boundary through a sealed, execute-only `PT_INTERP`
     loader memfd. The new mm is non-dumpable (`dumpable=2`, suidsafe: the ptrace-access gate denies
     same-uid peers).
   - The first package import, before any other module opens a descriptor, verifies four things: the exact
     descriptor table; the sealed original inputs, re-read from the actual memfd; that `/proc/self/exe` is
     that loader's node; and the process start time.
   - The witness is an immutable snapshot, admitted by identity and re-proved at EVERY custody use: pid,
     entry thread, lifetime, loader node and snapshot digest. The reviewed `--expect-plan` identity must
     equal the applied plan.
   - Every provider input is written into a memfd exactly and READ BACK, and the identity is the digest of
     the read-back bytes. So are the pre-image seed and the sealed output, which uses `_write_held_exact`.
   - Codex closed the self-issued marker, late `PR_SET_DUMPABLE`, fork, thread, copy and native-entry
     counters. The extra entry descriptors were diagnosed: libffi's static-trampoline descriptor opened by
     ctypes after the exec, plus the listing descriptor.
   - A non-CLI harness entry with no `--expect-plan` binds its FIRST applied plan once. The test runner uses
     one protected process per case.
5. **Canonical publication and compensation.**
   - The core-15 held witnessed journal (`hold_witnessed_staging`) is held through publication, the check,
     the LINEARIZATION re-read and the commit record.
   - Publication uses the journaled no-replace moves bound to the recorded parent nodes.
   - Linearization: before `applied.json`, the published name must still be the sealed node, and that
     node's bytes, re-read through the HELD descriptor, must equal the acceptance digest. Otherwise the
     owner refuses with `output_unauthentic`, and the composer's canonical compensation moves the published
     node out by its recorded node. There is no unlink.
   - An output-point swap of the stage refuses, the sealed node stays in the held original, and a foreign
     database is never written.
   - Controls: `LinearizationTests`, `OutputPointTests`, `RequiredRollbackTests`.
6. **Per-parent index.** The immutable index is built once per namespace. Preprocessing is counted against
   the declared bounds. Emitted entries and bytes are charged. A cursor past the end refuses
   (`NamespaceIndexTests`).
7. **No new kernel minimum.** A missing NULL-path statx, USER_NOTIF, ADDFD, close_range or listener gives a
   typed `confinement_unavailable` naming the feature, before execution (`SupportTests`).
   - Every architecture other than aarch64 refuses typed. That refusal is an OPEN blocker, not completion.
   - No dedicated users, privileged helpers, sysctl changes or new principals.
8. **Case A is never executed on the C2 route**, not even `--version`. The runtime version is the reviewed
   bundle's bound version.
   - The binding requires byte-identical reviewed shim and launcher bodies, and checks every launcher
     assignment and argument.
   - It models Node's resolution: the nearest `node_modules/<pkg>` must be the installed package's nested
     platform dependency; the installed package's name, version, bin and optionalDependencies are checked;
     and the platform `package.json` must have exactly the reviewed keys, with no `exports`, `main` or
     `type`.
   - All binding, snapshot and pre-image reads use the finite reader: non-blocking, no-follow, the
     observation required, exact size, a growth probe and a closing fstat, each chunk charged to the
     deadline.
   - Codex closed the shape, package-exports, case A execution, FIFO and overlap counters.

**Production evidence.**

- **Production commits** on `work/project-layout-001-content-c2`:
  - `ba2fae9f1` is the owner;
  - `2a5f84b03`, `0d814e4b0` and `8d103333f` are test-harness repairs only. The production source hashes
    are unchanged.
- **Pinned production sources** (SUPERSEDED by the platform batch pins below):
  - broker `2a0424a8`;
  - binding `13e94c17`;
  - protected owner `cfa121b6`;
  - `project_source_index` `5e2055be`;
  - step `ed180009`.
- **Union proof pass.** `c2b-proofs/scripts/run_all.sh` returned rc 0 in 62.8 s (log `cf329b40…`). The fresh
  manifest `SHA256SUMS` is `4b6312c131affb9e81daa002d2e5876bb26a929a0aa716c9845c677ba1901ea1` (326 files;
  superseded by `6308b943…7cf2`, see "Platform batch commits and pins"). The previous raw tree is archived as
  `raw-archive/union3-a07ccdf8`.
  - It re-pins the proofs to the production source through the new **P11**: the PRODUCTION modules run
    inside a real protected owner re-exec, with ONE original deadline.
  - **P11 plain:** PARITY true, 15 nodes and 19 edges for both the host and the broker.
  - **P11 git:** PARITY true, 18 nodes and 24 edges.
  - **P9** (harness) reproduces its earlier results.
  - The **P3, P4, P7 and P8** negative controls hold.
- **Focused production units** run with `pl-core-venv`: `test_source_intelligence_broker` and
  `test_update_layout_source_intelligence`. The protected journeys each run in their own protected owner.
  - **At `ba2fae9f1`:** 66 tests in 1051 s (log `96097072…`). 8 of the 10 protected native cases passed.
    The 2 failures are UNRESOLVED ASSERTION FAILURES:
    - the linearization retained-DB path, likely a test-coordinate issue;
    - the expiry whole-envelope census, which may still expose a real recovery defect until the secure census
      passes on the union.
  - **At `0d814e4b0`:** the run was STOPPED-UNQUALIFIED as a development run, before the canonical census
    helper and the cascade race fix were in.
  - **At `8d103333f`:** only the short cascade controls ran. A full focused run is OWED, after Codex reviews
    the remaining test implementation.
  - **The whole-envelope canonical compensation census is OPEN on this branch.** int4's `census_delta`
    needs the composer's `retained_coordination` rows, which exist only on the integration branch.
  - **The integration test patch is ACTIVE:** `codex-claude-review/c2-integration-census-patch/census.patch`,
    sha256 `e72148fd…6bfa`, base `1a5f73609`.
    - `git apply --check` returned rc 0 against the C2 base plus int4's census module.
    - It must be qualified after the reviewed core merge.

**Step reader and residue decoder repairs (2026-12-01).** Both are Codex counters on step `ed180009`; Codex
CLOSED both narrowly at step `61d0ef05` (`B/codex-c2-step-budget-and-retired-shadow-repair-replay.json`).

- Every applied, pre-image, published, held-final and record read of the step is the finite reader
  (`read_finite`): the budget is checked before the open, the open is `O_NONBLOCK|O_NOFOLLOW`, the read is
  bounded by the observed size and the limit, and a growth probe and a closing identity check must hold.
  Inside apply the budget is the ONE original one. Planning uses its own budget. Recovery, archive and residue
  admission each get a fresh finite budget (`_RECOVERY_SECONDS`), never a reused or expired apply budget.
- `_linearized` is finite: a per-chunk deadline, a size bound and a growth probe on the held descriptor, plus
  a closing identity check.
- The retired prototype's `build-shadow.json` and `check-shadow.json` carry NO authority. Their presence
  refuses residue admission, and nothing under a named node is waived.
- The deadline-identity recorder now records the archive and recovery intervals. Codex closed the recorder
  boundary at test commit `aae7f7150`.
- Step sha256: `ed18000934446db3870337af974c97f96e8538eda41de7ec1908ae116d908bd1` →
  `61d0ef05b1393e90b69f1c2284e5969b8e17974d78d922ff3ecd4b7bce8a43d4`. This invalidates ONLY the old P11 step
  pin. The P11 positive for the broker, binding and protected owner stands at its recorded pins until the one
  union re-pin.

**Per-platform implementation status (2026-12-01; reconciled through Q4).** Two things are distinct in every
row: the PRODUCTION flags and entries, which still REFUSE typed on every unqualified platform, and the TEST-ONLY
native qualification entry, which EXECUTED the x86_64 cells (Q1–Q4) without changing any production flag. Text
marked "originally" is the HISTORICAL state at the platform batch. Codex's readiness clarification applies: in binding
`13e94c17`, `PACKAGES` and `REVIEWED_SHAPES` cover ONLY aarch64 CodeGraph 1.6.2, and `_ld_cache` hardcoded the
aarch64 flags. The platform batch therefore adds IMPLEMENTATION, not qualification. Every native positive
stays OPEN. A typed refusal is never completion.

| Cell | Status | Exact reason |
|---|---|---|
| Linux aarch64 | IMPLEMENTED; native P2–P11 executed; release acceptance on HOLD | Root's review of the exact source, the whole-envelope census (integration patch), scale and the published-1.3.1 journeys are still open. |
| Linux x86_64: broker policy, registers, legacy calls, stat layout | IMPLEMENTED, UNQUALIFIED. Production entries refuse typed. The TEST-ONLY qualification entry EXECUTED this policy natively (Q1/Q2, Q3b; the strict verifier reports 0 failures and OPEN). Originally compiled and unit-tested only | `source_intelligence_arch.X86_64`: libseccomp 2.5.5 numbers; x32 and foreign-arch KILL; the legacy path calls are SERVED as their `*at` forms; `arch_prctl` is checked; `orig_rax`, `rax`, rdi/rsi/rdx/r10/r8/r9, the cookie in r9; a `rip -= 2` rewind that reloads `rax`; 216-byte `NT_PRSTATUS`; the x86_64 `struct stat`. Originally it had never executed natively (HISTORICAL; now executed through the test-only entry, see the native-cells row). In production, `require_support` and `Broker.launch` still refuse typed `confinement_unavailable` before any probe or stage. |
| Linux x86_64: binding (package, ELF machine, `ld.so.cache`) | IMPLEMENTED, UNQUALIFIED; PROFILE REVIEWED since the x86_64 reviewed-row batch (see "x86_64 reviewed bundle provenance"); the "unreviewed" text in this row is superseded | The package is `@colbymchenry/codegraph-linux-x64`. ELF `e_machine` is checked for node, the addon, every closure library and the loader. The `ld.so.cache` flags are `0x0303`, with a bounded parser. NO reviewed shim or launcher bytes are pinned: the x86_64 tarball is not available locally and no pinned CodeGraph acquisition path exists, so nothing was fetched. `derive_case_c` refuses typed `project.source_intelligence_profile_unreviewed` before any read. The registry `dist` record for 1.6.2 is recorded as an acquisition anchor only (metadata, not a shape). |
| Linux x86_64: protected owner `PT_INTERP` re-exec | IMPLEMENTED, UNQUALIFIED; the production entry refuses typed. The test-only entry executed it natively in the P8 rows (Q3b) | `execveat` is 322 and `close_range` is 436, and the interpreter's `e_machine` is checked. The entry refuses typed ("implemented but unqualified") before any syscall. |
| Linux x86_64: native P0–P11 cells | EXECUTED NATIVELY on `ubuntu-26.04-x86-nvidia`: Q1/Q2 at `aa936d8b3`, then EVERY cell again in Q3b at `bcb70f6e6` (broker pin changed), including the formerly MISSING P5 full table, P4 escape and P8 real core-15 rows. The strict verifier reports 0 failures but OPEN (QUALIFYING false): the postlin next-operation currentness. Codex's Q3b audit: 146 checks, 0 failures. Q4b at `487d21622`: the contained check under SQLite stage/writer custody returns on the unchanged DB natively (PASS, 1 OPEN). UNQUALIFIED; `X86_64.qualified` stays False | See "Native qualification batches Q3 and Q4". Postlin: CLOSED at component scope in Q5 (DEV aarch64, dispatch consumer); Q6 ran the native x86/P8 dispatch cell on the same applied DB (separate peer process); Codex CLOSED the next-operation consumer gap NARROWLY (78 checks, 0 failures); UNQUALIFIED. |
| Windows | Win32Ports EXECUTED NATIVELY (Q1). Broker-owned share-exclusive output objects IMPLEMENTED (unwired) with a native W9 COMPONENT counter PASS (Q3). BLOCKED: NT-debugger mediation (not implemented; W11 shows the unmodified CodeGraph 1.6.2 cannot run against held outputs without it), network confinement (loopback succeeds natively), a broker protected from birth. Input confinement is OPEN: restricting SIDs {RESTRICTED, Users, logon} + a RESTRICTED ACE per held input are implemented in Q4 (UNQUALIFIED, mock only; Q3 native showed RestrictedSids 0 before it), the set still admits Users- and logon-readable objects. Q5: a PATH-named bundle grant still refuses typed; broker-CREATED, broker-HELD bundle custody (`stage_bundle`, issued + admitted) is IMPLEMENTED, UNQUALIFIED (mock + Linux model; Win32 methods NEVER EXECUTED); input-confinement candidate (c) is DESIGN + planning, NOT WIRED. Q7 (all UNQUALIFIED, mock only, NOT WIRED): the 2c mediation core (`source_intelligence_windows_nt`), 2b mediation-layer refusal, (c) revision 2, the 2d relaunch plan; 2d protected-from-birth INFEASIBLE on the reviewed launch path without elevation, a separate account or Microsoft PPL signing. PRODUCTION refuses typed (no Windows entry has executed any Q5 or Q7 code) | See "Native qualification batch Q3". The broker never reads a by-path output. |
| macOS | BLOCKED; gated parts UNQUALIFIED | `source_intelligence_darwin`. The broker needs per-run directories with creating custody, and no accepted or qualified unprivileged creating design has been established (`DARWIN-CUSTODY-DESIGN.md` rev 4; this is not a proof that none exists): C1 and C7 are REFUTED and are not re-proposed, and C6 is on TECHNICAL HOLD. Same-uid by-path output authenticity is also unresolved. Implemented here: the deterministic deny-default Seatbelt profile text (unexecuted) and the typed refusal. NOT implemented: the Darwin bundle binding (Mach-O load commands and code signatures), the launcher and kqueue witness, and the `task_for_pid` denial witness. The binding refuses `provider_shape_unsupported` for every Darwin machine. |

The aarch64 F1, F2, policy identity and `struct stat` bytes are byte-identical before and after the profile
refactor: `c2-platform-logs/aarch64-policy-{before,after}.json`, pinned in
`tests/critical/test_source_intelligence_platforms.py`.

**Platform batch commits and pins.** All are on `work/project-layout-001-content-c2` and none is pushed:

- `1ddb2e4a9` is the step reader repair; `aae7f7150` is the recorder boundary; `c305c991a` is the platforms.
- sha256 changes:
  - broker `2a0424a8…113b` → `ca9b1031e60c7fb9ebc71844cc5fb41d77adb9d4bec692db49663fd4b4e83987`;
  - binding `13e94c17…43df` → `1573a364a12e52d2ef8876d206c489a095cde13cd0d4b3500c54c511159a314b`;
  - protected owner `cfa121b6…3a09` → `1d27043494f15b8bdee126a01089aae652a66c6c002fbb4ee464db7fef7034aa`;
  - `project_source_index` `5e2055be…76e8` → `173ba9a5ebb71a5c6aa0ef0b03c15217e2f9e43b047c62b439245ffc70fe3275`;
  - step `ed180009…8bd1` → `61d0ef05…43d4`.
- New modules:
  - `source_intelligence_arch` `bf71b858…a396`;
  - `source_intelligence_windows` `bbc0dfae…818d`;
  - `source_intelligence_darwin` `47be5aab…0dfe`.
- **Focused units** run with `pl-core-venv`, excluding only the protected native runner: 119 tests in 211.8 s,
  OK, with 10 skips (log `c2-platform-logs/units-platform-2.log`, `9802fe7c…72aa`). The 10 skips are the
  protected-entry discovery guards. The 17-minute protected native suite was NOT run, and no census rerun was
  made.
- **The ONE union re-pin.**
  - `c2b-proofs/scripts/run_all.sh` returned rc 0 in 62.8 s (`raw/union-pass.log`).
  - P11 now also pins the three new modules (`p11_production.py` and `run_all.sh` were edited for this, so their
    old-manifest entries mismatch, which is disclosed).
  - The previous raw tree is archived as `raw-archive/union4-4b6312c1`, together with its manifest copy.
  - The new manifest `SHA256SUMS` is `6308b94389ea88fc9b94e73a3928c0db6c621c4054451300f7e41517cad17cf2` (392
    files; `-c` OK).
  - Each result was checked individually:
    - **P11:** plain PARITY true at 15/19 = 15/19, and git PARITY true at 18/24 = 18/24, at the new pins
      (`raw/p11/source-pin.txt`, HEAD `c305c991a`).
    - **P9:** unchanged.
    - **P3:** the control accepts foreign bytes; the protected run accepts only the provider's own bytes; the
      foreign signal refuses.
    - **P4:** the tail case reads the output; the escape case is unwitnessed and never read; the deadline case
      refuses.
    - **P7:** protected and alias leave the host unchanged; the control changes it.
    - **P8:** the control accepts forged bytes; the protected run is authentic; the path write is refused at
      linearization and compensated; the post-linearization write is detected.
    - **P10:** OK, with 0 mismatches.
  - P3–P10 are HARNESS proofs; only P11 runs the production modules.
- **Census patch.** `census.patch` `e72148fd…6bfa` still passes `git apply --check` with rc 0 against C2
  `c305c991a`, plus int4 `5ff4fa375`'s `test_update_layout_compensation_census.py` (`7eaa4b22…`) copied
  read-only. One hunk applies at an offset of 42 lines. It is NOT applied, and it remains the active
  integration obligation.

**x86_64 reviewed bundle provenance (2026-12-01).** The "x86_64 review bytes missing" blocker is REMOVED.
Codex supplied the bytes read-only. The binding now carries a REVIEWED x86_64 1.6.2 row. The profile stays
UNQUALIFIED.

- **Artifact.** `codex-claude-review/c2-x86-bundle-review/codegraph-linux-x64-1.6.2.tgz`:
  - 64,299,092 bytes, sha256 `42da3e0834ca2423dbba1e6625d9d7d5a6bdeb533d78dd9eb6196053f035068e`;
  - registry `dist`: integrity
    `sha512-DJWizz1qHNr1MsbK6fz1mjVUQjeTH3T+L0D2BGaLkygWzBnNMG30MvLq1ae0m6cUV414U8aEow5Eb/kIORA8+w==` and
    shasum (sha1) `7fca3d49db06571846ca98bca778c4ee6e83553c`, 1321 members. These equal the committed
    `ACQUISITION_ANCHORS` and the fresh `registry-1.6.2.json`.
- **Receipts:**
  - Codex `review.json` (`286cd493…e724`);
  - Codex `B/codex-c2-arch-and-x86-lib-tree-independent-review.json`: all 1318 lib files were streamed, the lib
    tree is `f5c5b522…`, and there are no non-regular members;
  - this implementer's own in-memory inspection: `c2-platform-logs/x64-own-inspection.json` and
    `x64-lib-tree.json`.
  - No member was extracted, installed or executed.
- **The reviewed row** `REVIEWED_SHAPES[("x86_64", "1.6.2")]` pins the whole bundle:
  - the arch-independent installed shim, the same reviewed body as aarch64 (`80419260…`);
  - the launcher, byte-identical to aarch64 (`3184bbf5…`);
  - the platform `package.json` `15f267ae…`, with exactly the reviewed keys;
  - `node` `b2959781…` (123,438,592 B, `e_machine` 62, PT_INTERP `/lib64/ld-linux-x86-64.so.2`, no
    RPATH/RUNPATH);
  - the addon `aba46b16…` (34,594,040 B, `e_machine` 62);
  - the `lib/` tree digest `f5c5b522ecc2a1001e3d8f885c93fa621dda3551a6fb82558bd9a341ffc3aeae`.
  - The pins are checked from the bound digests, with no extra reads. The aarch64 row is unchanged.
- **Gate.** `require_qualified_profile()` now blocks an x86_64 PLAN typed (`confinement_unavailable`) before
  the binding. The same check runs at apply before the re-binding, and `require_support` and `launch` still
  refuse. Being reviewed and bound is NOT execution qualification.
- **Unit tests** (`tests/critical/test_source_intelligence_platforms.py`):
  - the reviewed REAL bytes bind (opt-in through `C2_X86_REVIEWED_TARBALL`; members are written as data, and
    only the loader and system libraries are synthetic on this aarch64 host);
  - a one-byte change to the launcher, `node` or the addon refuses `provider_shape_unsupported`;
  - the reviewed x86_64 bundle never binds as aarch64;
  - synthetic one-byte changes to `node`, the addon, a `lib/` file and `package.json`, and a wrong
    interpreter, refuse.

**Exact native x86_64 qualification plan** (to run ONLY when an x86_64 host is authorized and aligned:
`litai worker align`, with no dispatch before authorization). It mirrors the aarch64 evidence cell by cell.
Each cell must pass on a Linux x86_64 host with seccomp USER_NOTIF/TRACE, `NEW_LISTENER`, ADDFD,
`close_range` and NULL-path statx. A host without them gives a typed refusal, which is NOT completion. Then
flip `X86_64.qualified` and the protected owner's `SUPPORTED_ARCHITECTURES` in ONE reviewed change that pins
the exact source, and run the union.

1. **P0 host facts.** Record the arch, kernel, Yama, `fs.suid_dumpable`, `vm.memfd_noexec` and the seccomp
   actions. Change no sysctl.
2. **P1 binding.** The configured `codegraph` resolves to the reviewed x86_64 row. Derived case C equals the
   configured command's actual final `execve` (strace, execve/execveat only, private fixture). The
   environment delta is only `CODEGRAPH_HOST_PPID` and `PWD`.
3. **P2a, P2, P2b.**
   - The provider is non-dumpable, and the broker is denied `/proc/P/{mem,maps,environ,fd}` and
     `process_vm_readv`.
   - Paths are read by x86_64 register self-copy (rdi/rsi, a `rip -= 2` rewind).
   - Sealed `node` and the addon run, and every executable mapping is a sealed memfd or `[vdso]`.
   - `--version` prints 1.6.2, and `init` indexes the one-file fixture.
4. **P3 authenticity:** the control accepts foreign bytes; the protected run denies every peer channel on P
   and B; the foreign signal refuses.
5. **P4 shutdown:** tail, escape and deadline.
6. **P5 FD authority:** every metadata, import and network row is refused, and the legacy x86_64 `chmod`,
   `chown`, `link`, `symlink` and `utime*` forms give EPERM.
7. **P6 support:** simulated USER_NOTIF and ADDFD absence refuse typed.
8. **P7 inherited fds:** 70000, `RLIMIT_NOFILE-1` and the alias case, plus the keep-fd control.
9. **P8 owner boundary:** control, protected (the x86_64 `PT_INTERP` re-exec through `execveat` 322),
   pathwrite and postlin.
10. **P9 and P11 parity:** plain and git fixtures, case A on the host versus case C under the production
    broker in a protected owner. Require equal node/edge sets, status counts and integrity, every shutdown
    witnessed, and nothing sticky.
11. **x86_64-specific counters:**
    - an x32 syscall (`nr | 0x40000000`) KILLs;
    - an i386 `int 0x80` call KILLs (a foreign audit arch);
    - a legacy `open`, `stat`, `lstat`, `access`, `readlink`, `rename` or `unlink` is SERVED, never continued;
    - `getdents` gives ENOSYS;
    - `arch_prctl` other than SET_FS/GET_FS gives EPERM;
    - a re-entry with a changed `orig_rax`, r9 or `rip` refuses with no `PT_CONT`;
    - a notification with a foreign arch refuses.
12. **Journeys.**
    - The focused protected suite (`test_source_intelligence_broker`, `test_update_layout_source_intelligence`,
      `test_source_intelligence_platforms`) with every protected case in its own owner;
    - then the whole-envelope census integration test (patch `e72148fd`, once applied);
    - then the published-1.3.1 and native full-release journeys on x86_64.
13. **Union.** One `run_all` with the x86_64 cells added, a fresh manifest and independent review. No cell
    is waived; a typed refusal on a required cell keeps x86_64 OPEN.

**Consolidated pin after the x86_64 reviewed row and the Win32 ports (2026-12-01).**

- C2 HEAD is `b307d7de0`:
  - `53e031531` adds the x86_64 reviewed row and the plan gate;
  - `b307d7de0` adds the unexecuted Win32 ports.
- sha256 changes:
  - binding `1573a364` → `2d25032e36462449dd914df8a1896126094623e3a2ce4f95068ebf5311ae44da`;
  - broker `ca9b1031` → `72fd241a706f99ab2d0dba597bb3dd993f22ea1683d2d802ca8ea724c9aeb12c`;
  - step `61d0ef05` → `701ae93d894e9134bf31ed2a08a598a43d3744c1ebd3e028b73facd34e7830f7`;
  - windows `bbc0dfae` → `ae53c984043750885108c8119f8ec4db38f572b7691716150fba347d415a0758`.
- **Focused units:** 125 tests OK with 10 skips (`units-x86-reviewed-3.log`, `57f8aa76…`). The platform module
  then gave 46 OK after the Win32 ports (`units-win32-4.log`).
- **Union passes:**
  - two re-pins were made, one for the reviewed row and one for the Win32 ports, each archived
    (`raw-archive/union5-6308b943` and `union6-9fc166aa`);
  - the last `run_all` returned rc 0 in 144.5 s;
  - P11 plain 15/19 and git 18/24 are PARITY true at `b307d7de0`;
  - P9 is unchanged; P3, P4, P7 and P8 hold; P10 is OK.
  - **Current manifest `5936d5919f3a7d0fe6b0e83a57ed82df700d16aa1455bab72dff3b491993d31b` (524 files).**
- **Worker inventory.** `litai worker align --all` (read-only) wrote `c2-platform-logs/worker-align-all.json`;
  Codex read it independently.
  - ALIGNED:
    - `ubuntu-26.04-x86-nvidia` (Linux x86_64);
    - `windows-11`;
    - `macos` and `macos-cxwwhggjx0` (macOS arm64);
    - `natasha` (Linux aarch64).
  - Misaligned:
    - `meateater` and `macos-lyf66q362m` (model call);
    - `ubuntu-26.04` (disk).
  - Unreachable (transport): seven others.
  - The earlier "no workers" statement was WRONG. It is corrected here.
  - Nothing has been dispatched yet. The x86_64 cell needs an explicit, reviewed, test-only qualification entry,
    because `launch` refuses every unqualified profile and has no raw override. The Windows cell needs its Win32
    ports reviewed and an output-authenticity mechanism.

**Native qualification batch (2026-12-01).** This batch executes cells natively. It does NOT qualify a platform:
`X86_64.qualified`, both `SUPPORTED_ARCHITECTURES` tuples and the Windows typed refusal are unchanged, and C2
acceptance stays on HOLD. Aligned inventory first: `litai worker align --all` (read-only) reported the same five
aligned workers (`c2-native/align-all-1.json`).

1. **The explicit test-only qualification entry.** `source_intelligence_arch.QualificationGrant` (`f40e0d3ad`).
   - It names one registered, unqualified profile with a `native-qualification:` purpose. It is immutable and
     cannot be copied, pickled or forged: `admits` requires the exact type and an issued instance.
   - Only `support_facts`, `require_support`, `Broker` and `reexec_protected` take the keyword
     `qualification_grant`. `run_provider`, the step, `require_qualified_profile` and the CLI process entry do
     not, and no environment variable enables it.
   - `tests/critical/test_source_intelligence_qualification_entry.py` checks these facts. Its AST checks are
     LEXICAL and cover the current package only; they prove nothing about external callers. Codex reviewed the
     entry with no finding (`B/codex-c2-qualification-entry-source-review.json`).
2. **Production defects found natively, each repaired with a control:**
   - The support probe dup'ed to fixed fd 4000, so a 1024 soft `RLIMIT_NOFILE` gave a FALSE missing
     `close_range` on every architecture (`eda15315d`). Codex CLOSED it narrowly
     (`B/codex-c2-low-fd-support-probe-repair-replay.json`).
   - A python-build-standalone CPython 3.14 has no `fcntl.F_ADD_SEALS`, so the code now uses numeric seal
     constants (`9cb0e8a91`).
   - Sealing the x86_64 bundle (1318 `lib/` files) hit EMFILE under the 1024 soft limit. `reserve_descriptors`
     is now a lock-protected, only-raise reservation within the hard limit, with pending accounting; a refusal
     is typed and revokes nothing (`4149f9075`, `f1035c04a`). Codex's concurrency counter was CLOSED narrowly at
     broker `84148594` (`B/codex-c2-descriptor-reservation-concurrency-repair-replay.json`).
   - **x86_64 profile, reviewed kernel views** (`06423ab66`, `f1035c04a`). These are part of the x86_64 policy
     identity only; the aarch64 identity is byte-identical. Codex reviewed the readlink scope against a modeled
     tracee (`B/codex-c2-x86-proc-fd-readlink-scope-review.json`).
     - `readlinkat` of exactly `/proc/self/fd/<n>` answers ENOENT. glibc 2.43's rtld readlinks the main
       program's descriptor. A magic-link open stays unreviewed and sticky.
     - `/sys/devices/system/cpu/cpu0/tsc_freq_khz` answers ENOENT. V8 reads it during `init`.
3. **x86_64 cells on `ubuntu-26.04-x86-nvidia` (Linux 7.0.0-44-generic, glibc 2.43, Yama 1, suid_dumpable 2).**
   - **Harness.** The harness `c2b-proofs/scripts/x86/` (`x86q.py`, `probe.c`, `peer.py`) drives the PRODUCTION
     modules through the grant. It patches no gate: an observation-only `QBroker` hook runs between production
     trace stops.
   - **Q1** ran ONCE at candidate `aa936d8b3` in a fresh workspace (`c2-native/x86-q1-MANIFEST.sha256`):
     - production pins: broker `84148594`, arch `dc443af2`, binding `488abbe8`, protected owner `5caf58fc`,
       `project_source_index` `34082829`, step `701ae93d`;
     - 95 raw files, hashed in `x86-q1-raw.SHA256SUMS`.
   - **The bundle.** The reviewed `codegraph-linux-x64-1.6.2.tgz` (`42da3e08…`) sits under a private workspace
     npm-layout prefix, with the reviewed arch-independent shim package. Nothing was installed on the host.
   - **P0:** the host facts listed above, and seccomp `user_notif` and `trace` are available.
   - **P1:** binding 1.6.2. The final `execve` (strace) equals the derived case C. The environment delta is
     `CODEGRAPH_HOST_PPID` and `PWD`. Without the grant, support refuses typed.
   - **P6:** supported with the grant. Simulated USER_NOTIF or ADDFD absence refuses typed, and so does a run
     without the grant.
   - **x86 counters:**
     - an x32 syscall and `int 0x80` are KILLED (exit -31, never survived);
     - all 11 legacy path calls are SERVED and never continued;
     - the legacy `chmod`/`chown`/`lchown`/`link`/`symlink`/`mknod`/`utime*`, `fork`, `iopl`, `ioperm`,
       `modify_ldt` and `uselib` forms give EPERM, as do `fchmod` and `fchown`;
     - `getdents` gives ENOSYS;
     - `arch_prctl` GET_FS is allowed, while GET_GS, SET_GS and GET_CPUID give EPERM;
     - `socket` gives EPERM;
     - `rename`/`renameat` are served as `renameat2`, which is always EXDEV in production;
     - the x86_64 `struct stat` fields read back correctly;
     - the only sticky key is the deliberate `/etc/hostname`.
   - **P7:** host descriptors at 70000, at `RLIMIT_NOFILE-1` (524287) and at alias slot 1003 all give EBADF in
     both the cloexec and the inheritable mode, and the fixture is unchanged.
   - **P4:** the tail case reads the final write (`T19`) after POLLHUP. The deadline case gives a typed
     `command_timeout`. The escape case was NOT run, because the production policy refuses `fork`; the aarch64
     escape used a test-only permissive harness. It is REQUIRED, see below.
   - **P8:** the x86_64 `PT_INTERP` protected re-exec runs (`/memfd:litai-c2:owner-loader`, dumpable 2).
     - The control's peer writes the held stage.
     - In the protected run, every channel is denied (26/26: EACCES and EPERM) and the bytes are authentic.
     - This P8 is SYNTHETIC (Codex): an unlinked stage descriptor and a pipe. pathwrite, postlin, the pre-exec
       old-mm handle and the real core-15 rows were NOT run natively, and they are REQUIRED (see below).
   - **P9/P11 parity**, case A versus case C under the production broker in the protected owner:
     - plain: 15/19 = 15/19, git: 18/24 = 18/24;
     - all 5 broker steps (`--version`, init, status, sync, status) accepted with exit 0, witnessed and not
       sticky; integrity ok;
     - **P2a:** the broker is denied `/proc/P/{mem,maps,environ,fd}` (EACCES) and `process_vm_readv` (EPERM);
     - x86 legacy calls served per run: `stat` 404–414, `access` 141–143, `lstat` 39, `readlink` 22,
       `unlink` 14, `mkdir` 1.
   - **Native focused units:** 131 OK, 23 skips (tracked separately).
   - **P3 DISCLOSURE.** In Q1 the peer exchange fired on ld.so's own legacy `access`, BEFORE the output existed,
     so Q1 `p3-control` is a NON-PASS (CONTROL-DID-NOT-SHOW-FOREIGN). A targeted Q2 (`x86q-q2.py` `f6483716`,
     hook timing only, the same pins) produced:
     - the control ACCEPTS the foreign marker through the owner's output memfd;
     - the protected run accepts only the provider's bytes, and all 26 peer channel rows are denied;
     - the foreign signal refuses.
   - **Gate.** The Q1 wrapper's rc 0 was NOT a gate (Codex). `verify_x86.py` (`c9850562`) is a strict offline
     verifier: Q1 alone FAILS; Q1 plus Q2-P3 PASSES all 73 assertions and reports Q1's P3 as superseded. The
     harness now fails on any non-pass verdict, and its driver gates on the verifier. There was no broad rerun.
   - **Codex's independent artifact audit** (`B/codex-c2-native-x86-q1-q2-independent-artifact-audit.json`):
     43 checks PASS. It is NOT full P2–P9 acceptance.
   - **REQUIRED native cells still MISSING** (to run on the SAME candidate; Q1 and Q2 are kept as they are):
     - **P5:** the full FD-authority-table mutation and import rows, plus the host-side bytes, mode, mtime and
       xattrs control.
     - **P4:** the escaped-process negative (shutdown unwitnessed, output never read).
     - **P8:** the pre-exec old-mm handle, and the REAL core-15 publication/linearization tamper, compensation
       and currentness rows. Q1's P8 is synthetic: an unlinked stage descriptor and a pipe only.
   - **Still open for x86_64:**
     - the protected step journeys (published 1.3.1, native full update), which refuse typed until the
       reviewed flag flip;
     - the census integration;
     - scale.
4. **Windows on `windows-11`.**
   - **Win32 repairs** (`aa936d8b3`, Codex's four findings):
     - typed SDK structures, with ActiveProcessLimit at offset 40;
     - declared argtypes/restype and pointer-sized HANDLEs;
     - inheritance for exactly the allowlist, only around `CreateProcessAsUserW`;
     - every partial acquisition unwound;
     - an unassigned suspended child is terminated and its exit witnessed.
   - **Defects found natively** (`fa4667c1c`): an undefined name in `user_sid`, and a duplicate handle in
     `HANDLE_LIST` (error 87).
   - **Q1** ran ONCE at `fa4667c1c` (Windows NT 10.0.26300, CPython 3.12.10), with strict verdict PASS:
     - W0: the production entry refuses typed.
     - W2: job, token, suspended, assigned, resumed, active-zero, then the typed authenticity refusal; the
       output is never read. The job reads back ActiveProcessLimit 1, flags `0x2408` and UI `0xFF`.
     - W3: a second process is refused with 1816; the job's total is 1.
     - W4: an assign failure terminates the unassigned child (exit 1) and witnesses it.
     - W5: a typed deadline terminates the job.
     - W6: a same-user MEDIUM-integrity, admin-filtered peer gets 18/20 denied (only SYNCHRONIZE and limited
       query allowed). `DebugActiveProcess` gives 5, and a write open of a held input gives 32.
     - W8: a junction refuses before custody.
     - W7 (OUT OF SCOPE): the SSH session is elevated (High IL, Administrators enabled). An elevated same-user
       peer reaches every process right, because an administrator is root-equivalent and not claimed. It still
       gets 32 on the held input.
   - **Output authenticity: why the earlier routes cannot work.** The routes are by-path DACL, restricted token,
     AppContainer, integrity label and conditional ACE.
     - For a restricted or AppContainer token, the normal access pass runs over SIDs that are a SUBSET of the
       caller's: `CreateRestrictedToken` only removes or denies, and AppContainer adds only a second pass.
     - So any grant that lets the provider open the output BY PATH for write lets a same-user peer pass the same
       normal check. The peer's full token has no second pass.
     - NO_WRITE_UP stops only lower writers.
     - Token claims need SeTcb.
     - A peer can join the AppContainer.
   - **A FEASIBLE mechanism (designed, not implemented): broker-owned output objects.**
     - B creates each output file itself (the db and its `-wal`, `-shm` and `-journal` names) and HOLDS the
       creating handle with `FILE_SHARE_READ` only. W6 and W7 show natively that a held object refuses every
       other write open with sharing violation 32, whatever the DACL, even for an elevated peer.
     - Its DACL is protected, with an `OWNER RIGHTS` ACE granting no write.
     - The provider never opens the output by path. B runs it as its debugger and serves
       `NtCreateFile`/`NtOpenFile` for exactly those names by `DuplicateHandle` of its held object into P. This is
       the Windows analogue of ADDFD; B holds full rights on its own child.
     - B must itself run with the protected process DACL, as in §10.
     - After the job's active-zero, B reads the bytes back through its held handle.
   - **Why authenticity does not depend on interception completeness.**
     - An unintercepted by-path open fails, because of the sharing violation and the DACL.
     - The only write handles are in B and P.
     - Peers are denied `PROCESS_DUP_HANDLE`, `VM_*` and debug attach on P (W6), and must be on B.
   - **Not done.** The NT debugger mediation and its counters are NOT implemented: the x64 debug loop,
     breakpoints in ntdll, `OBJECT_ATTRIBUTES` decoding, `IO_STATUS_BLOCK` writes, and attribute queries for
     those names. A native P3-style Windows counter is also owed: the control (shared-write) accepts foreign
     bytes, and the held object accepts only provider bytes. Until then Windows stays BLOCKED, and it is a
     release blocker.
5. **macOS:** not attempted in this batch, for capacity reasons. C1 and C7 stay refuted, C6 is on hold, and
   nothing is re-proposed.
6. **Pins and the ONE union re-pin of this batch.**
   - C2 HEAD is `fa4667c1c`. The commits are `f40e0d3ad`, `eda15315d`, `9cb0e8a91`, `4149f9075`, `06423ab66`,
     `f1035c04a`, `aa936d8b3` and `fa4667c1c`.
   - sha256 changes:
     - broker `72fd241a` → `84148594…0b53da5`;
     - arch `bf71b858` → `dc443af2…`;
     - binding `2d25032e` → `488abbe8…`;
     - protected owner `1d270434` → `5caf58fc…`;
     - `project_source_index` `173ba9a5` → `34082829…`;
     - windows `ae53c984` → `4dfad728…`.
     - The step `701ae93d` and darwin `47be5aab` are unchanged.
   - **Union.**
     - The previous raw tree is archived as `raw-archive/union7-5936d591`, with its manifest copy.
     - `run_all.sh` returned rc 0, and each result was checked individually: P11 plain 15/19 and git 18/24 are
       PARITY at `fa4667c1c`; P9 is unchanged; the P3 control, protected and signal rows hold; P4 tail, escape
       (unwitnessed, never read) and deadline hold; P7 protected, alias and control hold; P8 control, protected,
       pathwrite (refused at linearization, compensated) and postlin (detected) hold; P10 is OK.
     - The native evidence is under `raw/native/`.
     - **The manifest at that batch (HISTORICAL; superseded by later re-pins) was `SHA256SUMS`
       `3a0e0342f0f10376846b64ba8fda91eb7dccacfdf314d2a08f56b094e5e3e020` (742 files).**

**Native qualification batch Q3 (2026-12-01).** This batch executes the cells Codex's Q1/Q2 audit found MISSING.
It does NOT qualify a platform: `X86_64.qualified`, both `SUPPORTED_ARCHITECTURES` tuples and the Windows typed
refusal are unchanged, and C2 acceptance stays on HOLD. `litai worker align --all` (read-only) first reported the
same five aligned workers (`c2-native/align-all-2.json`).

1. **Source changes** (so the x86_64 cells could NOT run on the Q1/Q2 candidate; EVERY x86_64 cell was re-run):
   - `4a5403b44` broker `84148594` → `2e0c6e6b`: a leader reaped BEFORE the original budget expired while a
     filtered task keeps the listener alive (an escape) is `shutdown_unwitnessed`, never `command_timeout`; the
     witness still waits on the ORIGINAL deadline (Codex read the diff: no immediate-HUP race, no budget reset).
     Two unit controls.
   - `4a5403b44` windows `4dfad728` → `e53748fa`: `plan_launch` unwinds the held inputs when the SID lookup or the
     plan construction fails (Codex CLOSED narrowly, `B/codex-c2-win32-sid-unwind-repair-replay.json`).
   - `bcb70f6e6` windows `e53748fa` → `6788b7d7`: broker-owned output objects (`hold_outputs`, `grant_outputs`,
     `read_output`; Win32 `create_output`, `duplicate_into`, `read_held`), UNQUALIFIED and UNWIRED.
   - Focused units 141 OK (2 skips) on aarch64 (`c2-native/units-batch-6.log`).
2. **x86_64 Q3b on `ubuntu-26.04-x86-nvidia`, candidate `bcb70f6e6`** (frozen bundle manifest `abadb2d3`; Codex
   audited it, `B/codex-c2-q3b-local-frozen-bundle-review.json`). Production pins: broker `2e0c6e6b`, arch
   `dc443af2`, binding `488abbe8`, protected owner `5caf58fc`, `project_source_index` `34082829`, step `701ae93d`,
   windows `6788b7d7`, darwin `47be5aab`. Local evidence `c2-native/x86-q3b/` (208 files, manifest
   `x86-q3b-MANIFEST.sha256` `8aad19d1…be77`).
   - **Q3a (disclosed NON-RUN).** The first attempt's protected cells exited 3: the new harness imported `ctypes`
     before the protected entry, and the worker's system interpreter's libffi opens a trampoline descriptor at
     import, so the entry's exact-descriptor witness CORRECTLY refused. It was stopped; raw kept in
     `c2-native/x86-q3a-raw/`. The harness now imports `ctypes` only after the entry.
   - **Q3b** ran every cell once. Four `p8real` cells first failed on the worker's logical workspace path
     (`~/literate-ai` is a symlink; the framework-resource observation correctly refuses a symlinked component).
     ONLY those four were re-run from the physical path (`run_p8real.sh`); the failed raw is kept in
     `raw/failed-logical-path/`.
   - **Strict verifier** `verify_x86.py --require-q3` (`9acbb680`): 112 assertions, **0 failures, rc 2 = OPEN,
     QUALIFYING false** (postlin next-operation; see below). Q1 + Q2 still PASS the old mode.
   - **All earlier cells re-ran at the new pins and hold:** P0, P1, P6, the x86 counters (x32 and int80 KILL -31,
     the legacy rows), P7 (EBADF at 70000, `RLIMIT_NOFILE-1` and 1003), P4 tail and deadline, P3 control (accepts
     FOREIGN), protected (all denied, authentic) and signal (refused), synthetic P8 control and protected, parity
     plain 15/19 and git 18/24, native units 141 OK (23 skips).
   - **P4 escape (NEW):** a TEST-ONLY F1 with ONE added rule allowing `clone(CLONE_UNTRACED|SIGCHLD)` (every other
     row is production); a typed `shutdown_unwitnessed` refusal at 20.0 s, so NO output is accepted. The harness
     itself reads the output memfd AFTER the refusal, only to observe the delayed write, which lands at 26.1 s
     (`accepted_output` is a literal null, not read instrumentation).
   - **P5 (NEW): 137 rows, 0 fails**: 10 descriptor classes (input, output, stdout, stderr, copy-out, copy-in, own
     pipe, eventfd, epoll, socket) x 9 metadata rows, each bound to its EXACT policy errno (EPERM, ENOTTY for
     `FS_IOC_SETFLAGS`, EINVAL for OFD); the read-only input's write rows give EINVAL/EBADF/EACCES; the output's
     writes and the POSIX record locks (SETLK, SETLKW, GETLK = F_UNLCK, unlock) on input and output SUCCEED; import
     (SCM_RIGHTS, recvmsg, pidfd_open, pidfd_getfd, open_by_handle_at, memfd_create), network and process rows
     EPERM; clone3/io_uring ENOSYS; the inherited slot EBADF; host-path rows ENOENT/EPERM and sticky (the run
     refuses `provider_refused`). The host fixture's bytes, mode, mtime, ctime, inode and `user.c2b-fixture`
     xattr are unchanged; the sealed input is unchanged. Codex reviewed the source and the ARM DEV raw
     (`B/codex-c2-q3-arm-dev-p5-repair-review.json`).
   - **P8 on the REAL core-15 publication path (NEW)**, each case one protected `PT_INTERP` owner and ONE reviewed
     update through the composer (real held journal, writer gate, journaled no-replace publication,
     post-publication check, held-descriptor linearization, canonical compensation). HARNESS ENTRY SEAM
     (disclosed): in that process only, `require_qualified_profile`, `require_support` and `run_provider` are
     rebound to carry the test-only grant; their gate bodies run unchanged with it.
     - **premem:** the sibling opened `/proc/O/mem` of the PRE-exec image (live read of 8 bytes); after the
       protected re-exec it reads and writes 0 bytes; all 15 peer channels on O are denied during custody; 3
       broker runs witnessed and accepted; the published DB's hash equals the committed identity.
     - **pathwrite:** the sibling writes the published path after publication → `the published CodeGraph
       database changed`, compensated before the SI step completes; the tampered node retained with its marker.
     - **lintamper:** the write lands immediately before the held-descriptor re-read → `_linearized` false,
       `output_unauthentic`, compensated; the seeded pre-image's bytes, inode and mode are restored exactly.
     - **postlin: PARTIAL, next-operation OPEN.** The post-commit write is not prevented, and the production
       `_image` primitive hashes the changed bytes. BUT no next valid operation binds or refuses it: the next
       update plan of a CONTAINED root selects no owner chain (by design), and the real contained operation
       `litai project source-intelligence check` REFUSES `snapshot_unsafe` even on the UNCHANGED committed DB
       (the positive control), so its refusal after the tamper is not detection.
3. **Implementation defect found by the postlin control** (native cause chain): CodeGraph 1.6.2 `status` CREATES
   `litai/.gitignore` in the shadow when absent; the evidence stage never issued that entry, so disposal refuses
   (`EvidenceStagingError: unknown or missing stage entry`). Probed on aarch64: an existing `.gitignore` (any
   content) is left untouched. Repair (this batch, after Q3b): the status stage issues `project/litai/.gitignore`
   itself before the provider runs; the exact-entry custody check is unchanged (`ccfa248c2`,
   `project_source_index` `34082829` → `2602e429`). This is a PARTIAL repair: an ARM DEV run of postlin on it
   (`raw/native/q3/arm-dev/dev8`) moves the control's cause to `created stage node was replaced or changed`,
   because CodeGraph opens the copied DB in WAL mode and creates and removes `codegraph.db-wal`/`-shm` in the staged
   data directory (strace on aarch64). That needs a custody design decision, NOT a relaxed check; it is NOT
   implemented. It is NOT natively re-run, and Q3b predates it, so no new pin is accepted. The contained-check
   control and the postlin next-operation stay OPEN.
4. **Windows Q3 on `windows-11`, candidate `bcb70f6e6`** (`c2-native/win-q3-q1-raw/`, `win-q3-q1.log`):
   - **W9 component proof only (PASS):** the broker creates the output CREATE_NEW and holds it; the toy provider
     writes only through the duplicated handle; the read-back happens only after the exact launch order,
     active-zero, exit 0 and the DESIGNED post-witness refusal. control (share READ|WRITE): the medium-IL sibling
     wrote 4 times and the read-back holds FOREIGN bytes; share-only (share READ, ordinary DACL): every write,
     append, delete, move open gets sharing violation 32, read-back genuine; protected (share READ + protected
     DACL): writes get 5, delete/move 32, read-back genuine.
   - **W10 input confinement: OPEN gaps, native.** Under the plan's restricted token the selected input reads
     through its held handle, but a file OUTSIDE the selection ALSO reads, and a loopback connect delivers
     `PROVIDER-NET`. RestrictedSids is 0 on the child and on the parent token. The profile/users listing rows are
     ERROR_PATH_NOT_FOUND (3), NOT a policy denial (the toy has no profile environment): namespace coverage is NOT
     claimed. The named-object open is 5.
   - **W11 CodeGraph 1.6.2 compatibility: UNRESOLVED.** The registry-verified win32-x64 bundle (sha256 `2d971d24`;
     Codex `B/codex-c2-win32-cg162-independent-registry-review.json`: node.exe `b3094d0b`, cmd `251faa4e`,
     package.json `d39bfe0c`) runs unmodified. Under the observation-only NT debugger (`ntobserve.py`, int3 on six
     ntdll stubs, emulating `mov r10, rcx`; no argument changed) `init` exits 0 and opens `codegraph.db` 3 times,
     `-shm` 4, `-wal` 2, `-journal` 2 (GENERIC_READ|WRITE, share READ|WRITE, OPEN_IF), opens `-wal/-shm/-journal`
     for DELETE, and creates/opens `codegraph.lock` (an output name the design's list omits). With the broker
     holding the four names share-READ and NO mediation, `init` exits 1: "attempt to write a readonly database".
     So the designed mediation must serve repeated opens of one object, the delete lifecycle and the lock name;
     duplicated handles share one file object (byte-range lock semantics), which is a further risk. No integrated
     unmodified-provider positive exists.
   - Windows stays BLOCKED: output authenticity (no NT mediation), input/network confinement (RestrictedSids 0),
     a broker protected from birth, and the W11 compatibility requirements are release blockers.
5. **macOS:** not attempted (capacity). C1 and C7 stay refuted, C6 on hold.
6. **The ONE union re-pin of this batch.** The previous raw tree is archived as `raw-archive/union8-3a0e0342` with
   its manifest copy. `run_all.sh` returned rc 0 in 51.2 s at HEAD `ccfa248c2` (clean). Each result was checked
   individually: P11 plain 15/19 and git 18/24 PARITY at the new pins; P3 control accepts foreign bytes, protected
   only the provider's, signal refuses; P4 tail reads the final write, escape unwitnessed and refused, deadline
   refused; P7 protected and alias leave the host unchanged, control changes it; P8 control and protected hold,
   pathwrite refused at linearization and compensated, postlin detected by the harness's named-file digest; P10
   OK. P3–P10 are HARNESS proofs. `raw/native/` holds the earlier native trees plus `raw/native/q3/` (x86 Q3a and
   Q3b, Windows Q3 and DEV1, the ARM DEV raw Codex reviewed, alignment, units, bundle manifests, the win32 registry
   record). **The manifest at Q3 (HISTORICAL; superseded by the Q4 re-pin below) was `SHA256SUMS`
   `799c65746a50ffb2f387db126aaed05d0fdd4a4624b067aa007c6b92898f5a5c` (1371 files: every file under `raw`,
   `raw-archive` and `scripts` except `__pycache__`; `-c` OK).** Production pins at the union: broker `2e0c6e6b`,
   binding `488abbe8`, protected owner `5caf58fc`, `project_source_index` `2602e429`, step `701ae93d`, arch
   `dc443af2`, windows `6788b7d7`, darwin `47be5aab`.
7. **Harness sha256 (old → new):** `probe.c` `0054dded` → `33bd4f6d`; `x86q.py` `c753475e` → `815a988b`;
   `verify_x86.py` `c9850562` → `9acbb680`; `run_x86.sh` `25643dde` → `531a04ce`; new `peer8.py` `93cd1107`,
   `run_p8real.sh` `5af8ce1c`; `peer.py` and `setup_x86.sh` unchanged. Windows: new `winq3.py` `62edc27f`,
   `winpeer3.py` `0531dd6c`, `winq_common.py` `0587f299`, `ntobserve.py` `e8fadd33`.

**Native qualification batch Q4 (2026-12-01): SQLite stage/writer custody of the contained check.** No platform
is qualified: `X86_64.qualified`, both `SUPPORTED_ARCHITECTURES` tuples and the Windows typed refusal are
unchanged, and C2 acceptance stays on HOLD.

1. **Cause (reproduced on aarch64 with the real CodeGraph 1.6.2).** The broker publishes the database sealed in
   rollback-journal form (`_seal_bytes` sets bytes 18/19 to 1). The contained `check` copies it into the evidence
   stage, and the provider's `status` opens it read-write with `journal_mode=WAL` (Codex,
   `B/codex-c2-cg162-status-wal-source-review.json`: `status` has only `--json`, calls `CodeGraph.open` without
   `readOnly`, and no read-only CLI option exists). SQLite therefore commits a journal-mode transition on the
   staged copy. It creates and removes `codegraph.db-journal`, `-wal` and `-shm`, and rewrites ONLY header bytes
   18, 19, 24–27, 92–99. The size and inode stay the same. The stage's exact disposal check then refused
   ("created stage node was replaced or changed"). A database copied in WAL form avoids the rewrite, but the
   sidecars remain, and the published form is rollback-journal, so explicit custody is required.
2. **Repair, committed `487d21622`** (provider and invocation UNMODIFIED; no unknown-entry waiver; disposal
   verification unchanged):
   - `EvidenceStage.rewritten(relative, transients, admit, limit)` (`adapters/evidence_staging.py`
     `06f5bcf5` → `db07abeb`). It gives explicit custody to ONE external native writer of an original, closed,
     created file:
     - the stage must be exact on entry, the named transients absent, and no other writer live;
     - a pinned read descriptor captures the pre-image under an exact read bound;
     - after the writer, a STRICT reader (no write sharing on Windows) stays open across the postimage read,
       the admission and the final exact-stage check;
     - the same native node, mode, owner and link count are required;
     - a remaining transient is refused and the stage is preserved;
     - any other entry stays unknown and is refused;
     - only on admission does the postimage replace the recorded node.
     Codex CLOSED the draft repairs narrowly (`B/codex-c2-stage-rewrite-bound-and-pin-repair-replay.json`).
   - `project_source_index` (`2602e429` → `724570c0`):
     - `_status_in_custody` runs the unmodified `status` inside that custody, with exactly the three SQLite
       sidecars as transients;
     - `_sqlite_journal_mode_transition` admits only equal size, identical bytes outside those header fields,
       WAL format versions (2, 2), and version-valid-for equal to the change counter;
     - a refused admission raises `project.source_intelligence_database_changed`, and the stage is retained.
   - DEV controls: `tests/critical/test_source_index_status_wal_custody.py` (`23695186`), 13 OK on aarch64,
     including the real configured 1.6.2 `check`:
     - an unchanged sealed DB passes twice and the stage is disposed;
     - a staged tamper is refused `database_changed`;
     - an unknown `codegraph.lock` is refused `snapshot_unsafe` ("unknown or missing stage entry");
     - a remaining transient, a replaced node, a pre-existing transient and the read bound are each refused.
     The baseline is `ccfa248c2` plus a test-compat import shim (NOT a byte-exact clean control). On it, the
     unchanged-DB control refuses "created stage node was replaced or changed". Focused units: 174 OK (2 skips).
3. **x86_64 Q4 on `ubuntu-26.04-x86-nvidia`, candidate `487d21622`** (`litai worker align --all`
   `align-all-4.json`: the x86 worker aligned; raw `raw/native/q4/`):
   - **Q4a INVALID (harness).** `src.tar` carried only `src` and `tests`, and the test fixture reads
     `<root>/literate.project.json`, so `ccheck` and 3 of the 13 units errored with `FileNotFoundError` before any
     custody code ran. p8real-postlin ran (POSTLIN-PARTIAL). Kept as `x86-q4a-pull/`; not counted. The dispatch also
     copied `$Bd/*`, which fails on a local `__pycache__/` directory, so it now copies exactly the manifest files
     (`q4-dispatch.sh` `da565544` → `bc1b57dd`).
   - **Q4b** (new workspace `c2q-x86-q4b`, `src.tar` `e1c0e906` = `src tests literate.project.json` at
     `487d21622`): every cell ran ONCE natively. `ccheck` = `CONTAINED-CHECK-CUSTODY-HELD`: the reviewed linux-x64
     tgz (`42da3e08`) equals the active runtime tree member by member, and `derive_case_c` binds the same configured
     shim. The unchanged sealed DB returns `current` twice with the same identity, and both stages are disposed.
     A staged tamper is refused `database_changed` from the rewrite admission, and the stage is retained. An unknown
     entry is refused `snapshot_unsafe`, and the stage is retained. The custody unit module ran 13 OK natively,
     with no skips. p8real-postlin: the strict positive control returns `current` on the unchanged committed DB.
     The strict offline verifier (`verify_x86.py --q4`, `cda6d5f3`) with `Q4_EXPECTED_PIN` (the 9 critical
     modules from `git show 487d21622`, `q4b-expected-pin.json`) reports PASS, 0 failures, 1 OPEN, and
     **QUALIFYING false** (`x86-q4b-verify-local.json`). Codex's independent audit
     (`B/codex-c2-q4b-independent-provenance-and-custody-review.json`, 30 checks, 0 failures) found that the raw
     checksums match, all 9 pins equal the frozen `src.tar`, the binding's node, bin JS and package digests equal
     the reviewed tgz, and both cells use one pin. It ACCEPTED, NARROWLY, the contained SQLite
     control/tamper/unknown proof on native x86: ordinary Case A, dumpable 1. That is NOT the protected broker and
     NOT the full union.
4. **Postlin next-operation currentness: OPEN (scope: §10, "Changes after the linearization point").** A post-commit mutation is NOT prevented. §10
   requires it to be DETECTED by currentness and the database identity bound in the plan. It does NOT require
   freezing the committed hash, so no operation should refuse every legitimate post-commit edit. In Q4b, BEFORE
   and AFTER the peer's post-commit write, the contained check returns `current`, but the canonical
   `database_identity` changes (`f688ff1c` → `c649078f`, Codex), and so does the raw `_image`
   (`755d6b52` → `1177d77e`). A changed CLI identity is PARTIAL evidence only. **Still to show:** that a real
   lifecycle, plan or cache CONSUMER (`require_lifecycle_project_index`, or the validation observation) rebinds to
   the new preimage or invalidates on the changed canonical identity. The actual consumers are
   `require_lifecycle_project_index` (called at `cli/build_run.py:510`, `rebuild.py:2131`, `generation.py:116` and
   `source_to_specification.py:407`) and the validation observation embedded at `validation.py:1092`. Another
   migration plan on a contained project does not count. Source trace (Codex, then this batch; NO run):
   - `generation.py:112` discards the helper's result;
   - `rebuild.py` and `build_run.py:510` only return the observation;
   - `project_validation:1092` embeds it, but `authority_identity` is the authority review's identity;
   - the rebuild cache's `source_intelligence_identity` is the GENERATED-workspace intelligence
     (`adapters/lifecycle/local.py:760/812`), not the project's `litai/codegraph.db`;
   - the legacy `SourceIntelligenceArtifact.from_legacy_generated` requires a `.codegraph` path.
   The ONE supported consumer found that binds the project index's canonical `database_identity` is remote
   execution dispatch. `cli/execution_workers.py:557` calls `require_lifecycle_project_index`, and `:640` binds
   `index["database_identity"]` into `ExecutionDispatchRequest.source_index_identity`
   (`contracts/execution_dispatch.py:1297`). That field is part of the request's `identity()`, which is
   `canonical_identity(to_dict())`, and of the remote evidence record (`contracts/remote_evidence.py:261/472`).
   **Next proof (not run):** an unchanged-control versus peer-change differential through THAT consumer: the
   dispatch request identity and the evidence `source_index_identity` must change with the post-commit write and
   stay equal on the control. Until then postlin is PARTIAL, and §10's "identity bound in the plan" is
   evidenced only for the dispatch path, not yet run.
5. **Compensation lineage-lock defect (SEPARATE from the SQLite item; pre-existing; fixed).** units-focused-2
   (41 ran, 1 FAIL, 10 skip) failed `DeadlinePlumbingTests.test_expiry_during_the_applied_binding_is_typed_with_no_later_effect`
   at `:886`: the pre-existing `.literate/repository-lineage.lock` kept its mode and bytes but changed its inode.
   - The A/B (`expiry-ab/`) shows the same assertion on both sides, with 1 failure, 0 errors, 0 skips and the
     protected witness true. The baseline tree's `src`/`tests` are byte-identical to `ccfa248c2`. So the failure
     is pre-existing, NOT caused by the custody.
   - The native lifecycle was traced with three audit-hook DEV runs (`locktrace/`; Python audit events plus
     inode snapshots of the root, `litai/` and journal `future/` coordinates):
     - the metadata migration creates a NEW `future`/`litai` lock and leaves the root original in place;
     - the output/config owner then RETIRES the idle root lock into its journal by a native exclusive rename
       (`retire_idle_lock` → `…/00002-repository-lineage.lock`);
     - its compensation did not reverse that ("idle-lock retirement is not reversed (design §7.1)");
     - the metadata rollback's `_reserve` therefore re-created the root coordinate with `O_CREAT` as a new node.
   - Current core (`pl-core-wt-int4` `efe200dbf`) already fixes this at its owners as core-16, `ab439129d`:
     - output/config compensation restores each retired node by recorded node, using the exclusive no-replace
       movers, after a security check;
     - the metadata rollback refuses typed rather than re-create a pre-existing root coordinate;
     - created coordination is reported by creating witness;
     - it adds `test_update_layout_compensation_census.py`.
   - It was cherry-picked cleanly onto the C2 branch as `799419e7b` (`-x`). That is an OLD core cherry-pick, not the
     current full core union. No inode assertion was dropped, and no prefix exemption was added.
   - The core census module's `setUp` asserted that the DEFAULT owner list was the 5 core owners; the C2 branch
     registers 7, so 5 of its 7 tests failed in `setUp` and never executed their bodies. Repair (Codex): select the
     intended registered core owners explicitly and assert their order. The module's scope and its inode and
     security assertions are unchanged.
   - Verification (DEV aarch64, raw `raw/native/q4/verify-799419e7b/` and `census-4bb6b5898/`):
     - at `799419e7b`, the expiry case is OK: RAN 1, FAILURES 0, 88.96 s, protected witness true, census
       `changed=[]`;
     - the full `test_update_layout_source_intelligence` module ran 26 tests OK, 10 skipped, in 1015.8 s, and all 9
       protected child cases are OK;
     - the compatibility census module failed 5 of 7 in `setUp` there. After the explicit core-owner selection,
       at `4bb6b5898` it ran 7/7 OK in 259.6 s. `1b2843478` then dropped a stale registered-prefix assertion: the
       current core inserts renewal before finalization, so only the relative order is asserted; that change was
       not re-run.
     At the union, the CURRENT core census module (the full 7-owner chain: metadata, catalog, framework,
     renewal, finalization, output/config, content) is kept and extended for SI. It is never replaced by this
     compatibility file. The full core + SI chain is separate, required work.
   - The canonical strict census helper is still integrated with the final core union, as planned; pending
     `census.patch` `e72148fd` must not hide such a difference.
6. **Windows (`windows-11` MISALIGNED: 8 GiB free against the template's 10 GiB).** `litai worker cleanup` and any
   hand repair need the user's authorization, so NO Windows native run was made this batch. In source,
   UNQUALIFIED (mock/fake-DLL unit tests only; never executed on Windows), `53a540f8e` + `4b4baf75f`:
   - **2a restricting SIDs (implemented, and still OPEN as a confinement design):** the provider token's `SidsToRestrict` is EXACTLY {RESTRICTED
     `S-1-5-12`, Users `S-1-5-32-545`, the session logon SID `S-1-5-5-X-Y`}. Any other logon SID shape refuses, and
     the broker refuses a plan without the exact set before any job exists. The broker adds ONE RESTRICTED ACE on
     each HELD staged input (opened `READ_CONTROL|WRITE_DAC` only, share READ, reparse not followed, the held file
     id required; ONE non-inherited read ACE by handle). The FIRST form also gave the provider bundle an
     inherited ACE by `SetNamedSecurityInfoW` on any supplied path. Codex found that a recursive by-name mutation.
     A scratch inventory repair was then countered too (`B/codex-c2-win32-private-bundle-redirection-counter.json`):
     a lexical stage check plus per-node file ids does not stop an ancestor-directory redirection between
     inventory and grant, and the enumeration was not bounded during the scan. **Landed (`4b4baf75f`):**
     - ANY bundle grant refuses typed before anything is opened, until broker-CREATED, broker-HELD directory
       custody exists through inventory and grant, with the original deadline and a per-entry charge during
       enumeration (NOT implemented);
     - no by-name, inherited or recursive grant remains.
     Any failure releases every held input. **The design gap is OPEN (Codex):** a restricting set of {RESTRICTED,
     Users, logon} does NOT limit reads to the selection. Any object that grants Users or the logon SID read also
     passes the second access check (CreateRestrictedToken's dual check), so dedicated RESTRICTED grants do not
     make up for broad restricting SIDs. The tests check the token's contents and the port calls, not
     enforcement. Required NATIVE controls, outside the selected tree: negatives for a user-only ACL, an explicit
     Users-read ACL and an explicit logon-read ACL; positives for the selected input and the system
     dependencies.
   - **W10 harness fixes (implemented, not run):** `scripts/win/winq4.py` (`38466025`, from `winq3.py`
     `62edc27f`, which is unchanged) takes the outside file as an EXPLICIT argument. That file must exist and must
     not be under the run workspace (Q3 created it under WORK_DIR). Only `winerror` 5 counts as a policy DENIAL;
     every other error is recorded as ERROR (Q3 counted path-not-found 3 as DENIED).
   - **Still release blockers:**
     - 2b network confinement: loopback delivered natively in Q3, and a restricted token does not confine the
       network;
     - 2c NT-debugger mediation of the unmodified provider's by-path opens: repeated opens, the delete
       lifecycle, `codegraph.lock` (W11);
     - 2d a broker protected from birth: NOT possible unprivileged, because the broker's own process object is
       created by the user's shell with the default DACL before any broker code runs, and an unprivileged process
       cannot ask its creator to apply a protected descriptor;
     - the native run of 2a and W10 on an aligned `windows-11`.
   - **Design for the remaining Windows input custody (DESIGN ONLY; not implemented, not run):**
     - *Held-directory custody for the bundle.* The broker CREATES the per-run stage directory itself (CREATE_NEW,
       protected DACL) and HOLDS its handle with share READ and no DELETE sharing, so the stage cannot be renamed
       or deleted while held. It then creates every bundle subdirectory and file RELATIVE TO A HELD PARENT
       HANDLE (`NtCreateFile` with `RootDirectory`, `FILE_OPEN_REPARSE_POINT`, CREATE_NEW). It copies bytes from
       the reviewed tgz members (never from a live installed tree) and keeps each created directory's handle held
       through the grant. Each grant is then by the CREATED handle itself (`SetSecurityInfo`, opened with
       `WRITE_DAC` at creation), so no path is re-resolved and no ancestor can be redirected between inventory and
       grant. The inventory IS the creation record, so there is no enumeration of an existing tree.
     - *Bounds.* Creation is driven by the reviewed tgz member list. The original deadline is checked and a
       per-entry charge is taken BEFORE each member is created; the entry count and total bytes are capped before
       the first create. Any later enumeration (none is planned) would use `NtQueryDirectoryFile` in fixed-size
       batches under the same charge, never a materialised list.
     - *Input confinement.* The restricting set must stop admitting broadly readable objects.
       - Candidate (a), restricting to {RESTRICTED, logon} with Users removed, is **REFUTED as incomplete**
         (Codex). It still necessarily admits an outside file with an explicit logon-read ACE, so it cannot pass
         its own logon-read negative, and system-DLL compatibility would not change that.
       - Candidate (b), a per-run restricting group SID, is a new principal, so it is a PROPOSAL only.
       - What is required instead: mediate or broker the exact desktop and IPC needs WITHOUT granting a broadly
         readable file namespace, or another design that qualifies under existing authority. Native controls
       on an aligned `windows-11`, all OUTSIDE the selected tree: NEGATIVES for a user-only ACL file, an explicit
       Users-read file and an explicit logon-read file (each must be winerror 5); POSITIVES for the held selected
       input and the system dependencies. Only winerror 5 counts as a denial (`winq4.py`).
     - *Not covered by this design:* 2b network, 2c NT mediation and 2d protected-from-birth stay blockers as
       stated above.
7. **macOS:** not attempted (capacity). C1 and C7 stay refuted, C6 on hold.
8. **Pins.** The native Q4b evidence binds `487d21622`. The C2 HEAD after this batch is `1b2843478`
   (`487d21622` → `53a540f8e` Windows 2a → `799419e7b` core-16 cherry-pick → `4b4baf75f` Windows 2a repair →
   `4bb6b5898` census module core-owner selection → `1b2843478` relative order only). Against the Q4b pin it changes `source_intelligence_windows`
   (`6788b7d7` → `edfc2cbb`, mock-only) and the two layout owners
   (`project_layout_output_owner` → `a221a379`, `project_layout_migration` → `eb6379ca`). So NO native cell
   covers the HEAD pin. HEAD pins: broker `2e0c6e6b`, binding `488abbe8`, protected owner `5caf58fc`,
   `project_source_index` `724570c0`, step `701ae93d`, arch `dc443af2`, windows `edfc2cbb`, darwin `47be5aab`,
   `evidence_staging` `db07abeb`.
9. **The ONE union re-pin of this batch.** The previous raw tree (manifest `799c6574`) is archived as
   `raw-archive/union9-799c6574` with its manifest copy; all 627 of its raw rows verify there.
   - `run_all.sh` (`8f8272c2` → `8d7f1672`: the P11 pin line now also names `adapters/evidence_staging.py`) returned
     rc 0 in 50.9 s at C2 HEAD `1b2843478` (clean).
   - Each result was checked individually:
     - P11 plain 15/19 and git 18/24 PARITY, at the 9 HEAD pins of item 8;
     - P3: the control accepts foreign bytes, protected accepts only the provider's, signal refuses;
     - P4: tail reads the final write, escape is unwitnessed and refused (`output_read` false), deadline refused;
     - P7: protected and alias give EBADF, and the control writes;
     - P8: control accepts inauthentic bytes, protected is authentic, pathwrite is refused at linearization
       (`output_unauthentic`) and compensated, postlin is detected by the harness's named-file digest (the DEV
       form; the native consumer binding stays OPEN, item 4);
     - P10 OK.
     P3–P10 are HARNESS proofs.
   - `raw/native/q4/` holds Q4a (invalid, kept) and Q4b, the alignment reports, the expiry A/B, the three
     lock traces, the verification and census logs, the dispatch original and the Windows patch scripts.
   - **The manifest after this re-pin is `SHA256SUMS`
     `d5a16179b78150bcf03a50b2766b07fddc08f6fadb6cc19e10669163ea6e6918` (2093 files: every file under `raw`,
     `raw-archive` and `scripts` except `__pycache__`; `-c` OK).**
   - Harness sha256 (old → new): `x86q.py` `815a988b` → `26e774bb`; `verify_x86.py` `9acbb680` → `cda6d5f3`; new
     `run_q4.sh` `335eff8b`, `q4-dispatch.sh` `bc1b57dd`; new Windows `winq4.py` `38466025` (`winq3.py` unchanged).

**Batch Q5 (2026-12-01): postlin consumer binding, Windows bundle custody, input-confinement candidate (c).**
Nothing is qualified. `X86_64.qualified`, both `SUPPORTED_ARCHITECTURES` tuples and the Windows typed refusal are
unchanged; C2 stays on HOLD. No worker dispatch; `windows-11` is still MISALIGNED and was not touched.

1. **Postlin through the dispatch consumer: CLOSED at COMPONENT scope (Codex,
   `B/codex-c2-dispatch-snapshot-component-proof-review.json`).**
   - `tests/critical/test_source_index_dispatch_consumer_binding.py` drives the REAL
     `create_execution_dispatch_request` (`cli/execution_workers.py:436`; `require_lifecycle_project_index` at
     `:557` with the default `synchronize=True`; `source_index_identity` at `:640`) on a contained
     `litai/codegraph.db` fixture, with the real CodeGraph 1.6.2 on the host (case A), in REQUIRED and PREFERRED
     modes. A matching or stale result is judged by the real `_validated_result`
     (`execution.dispatcher_request_mismatch`).
   - **First run INVALID (kept):** at `c553a3a12`, 8 run / 29.5 s / 8 FAIL, all at an over-strong control that
     required equal identities across two requests. CodeGraph 1.6.2 `sync` rewrites the `project_metadata`
     `indexed_at_commit` / `indexed_dirty_paths` timestamps on EVERY call (separate diagnostic), so two real
     syncs legitimately bind different snapshots. That run is neither a production failure nor a pass, and sync
     was NOT stabilised, filtered or disabled.
   - **Corrected proof at `10c7141fa`: 8 run / 29.153 s / OK, no skips.** In each case:
     - the request binds EXACTLY the consumed snapshot: an observation-only wrapper on `_copy_database_snapshot`
       (it calls the original, returns its value unchanged, then reads the staged target) shows
       `source_index_identity` == the returned identity == an independent sha256 of the snapshot bytes. The request and
       authority identities derive from it;
     - the stable control is the SAME request round-tripped through `from_dict(to_dict())`, and its matching
       result is accepted;
     - after a MODELED peer SQLite marker (an in-process write, not a separate peer process), the consumed
       snapshot independently carries the marker row. It binds new request and authority identities, the old
       well-formed result is REFUSED (exact `request_mismatch`), and the matching result is accepted;
     - the Q4b raw by-path marker (offset 200) is carried in the consumed snapshot bytes in both modes (no
       refusal, no fallback);
     - a legitimate source edit is NOT refused; the request forms and rebinds.
   - **Seams (disclosed):** a fixed `plan_from_args` plan; an implicit local worker; a local handler returning a
     prepared result; the observation-only snapshot wrapper. This is an isolated binding-contract proof, NOT
     frozen project or release evidence, and it was not run on native x86.
   - **Owed:**
     - native x86/P8 on the same applied DB, and the final frozen union;
     - narrowing the test's accepted refusal causes: generic `command_failed` must not count. The observed
       positives took the marker-carrying branch, so the result stands. This is batched with the native harness
       integration, with no rerun for wording;
     - no package-provenance claim from the version-only `_pinned_codegraph` guard.
2. **Windows bundle: broker-CREATED, broker-HELD directory custody (IMPLEMENTED, UNQUALIFIED; mock + Linux
   dir-fd model only; the Win32 methods are written and have NEVER EXECUTED).** Commits `a4b01f8a7` and `57ea4b8fd`;
   `source_intelligence_windows` `edfc2cbb` → `f0ded6ac` (the final hash includes item 3).
   - **Creation.** `stage_bundle` creates the private stage itself (`NtCreateFile`, `FILE_CREATE`, reparse
     points not followed, share READ only). It then creates every member RELATIVE to a held parent handle, from
     the reviewed member list.
   - **Bounds.** Members are consumed LAZILY under the type, name, entry and byte caps and the original deadline.
     The deadline is also charged before each create, before EVERY enumeration batch (including dot-only batches)
     and for each enumerated entry.
   - **Inventory BY HANDLE.** No entry may carry the reparse attribute, and each must bind its created file id. No
     foreign or unknown entry is allowed; a flood refuses at the first excess entry; a lost entry refuses; and
     every held handle must re-report its id.
   - **Native enumeration.** It uses a bounded 64 KiB `FILE_ID_EXTD_DIR_INFO` buffer and a typed parser. Rows
     beyond the batch are queued per handle: never dropped, and the cursor is never restarted.
   - **Grant and release.** The RESTRICTED read grant is made BY THE CREATING HANDLE, on owned entries only. On
     release, each grant is revoked by handle, every handle is closed and the stage is retained.
   - **Issued custody.** The custody is bound to the issuing ports, the ORIGINAL deadline, immutable entries and a
     receipt. `admit_bundle` runs in `plan_launch` before any input opens. It refuses forged, stale, released,
     substituted and foreign values. A PATH-named bundle still refuses typed.
   - **Entry DACL.** It is `D:P(A;;RC;;;OW)(A;;FRFWFX;;;<user>)`: the user is never given `FA`, which would include
     `WRITE_DAC` and `WRITE_OWNER`. This is a source improvement ONLY. The DACL is not claimed private, and a native
     same-user `WRITE_DAC` / security-change negative is owed.
   - **Model evidence.** Codex's redirection counter (`bundle/lib` replaced by a link to an outside directory after
     creation and before inventory) REFUSES, with no grant on anything. Codex's replay
     `B/codex-c2-win-custody-admission-bounds-parser-repair-replay.json` CLOSED the forged admission, eager input
     and native row bound narrowly, at model scope. The model cannot represent share modes, so it is strictly
     harder than the native case.
   - **Owed natively:**
     - the provider's BY-PATH open of the held stage (the volume root to stage resolution);
     - the creator's `WRITE_DAC` on the creating handle under the supplied DACL;
     - the same-user `WRITE_DAC` negative.
3. **Input confinement candidate (c) (DESIGN + planning code, UNQUALIFIED, NOT WIRED; `717e70b6d`).**
   (a) `{RESTRICTED, logon}` stays REFUTED, and 2a's `{RESTRICTED, Users, logon}` stays insufficient. (c)
   removes BOTH broad SIDs and mediates each need explicitly:
   - **token:** restricting EXACTLY `{RESTRICTED}`, Administrators deny-only, Low integrity, and a default DACL
     of the user + RESTRICTED only;
   - **desktop:** a broker-created PRIVATE window station + desktop per run, with protected DACLs; RESTRICTED gets
     only minimal rights (measured); the logon SID and the interactive `WinSta0` are never used;
   - **console/IPC:** `DETACHED_PROCESS | CREATE_NO_WINDOW` (no conhost); stdio are broker-created anonymous pipes
     in the exact inheritance allowlist; no named pipe, ALPC or RPC endpoint is granted. A measured need is a gap,
     never a broad grant;
   - **files:** the held inputs and the bundle carry RESTRICTED read by handle. A system dependency that is not
     RESTRICTED-readable as shipped is a typed refusal, NEVER a fallback to Users or logon;
   - **residual (stated):** an object that explicitly grants RESTRICTED (the shipped system namespace, or a
     same-user peer's own file) still passes the second check. Which of those the unmodified provider opens by path
     is enforced only by 2c.
   `candidate_c_refusals` reports every broad admission (2a, (a), an Everyone default-DACL entry, `WinSta0`, logon
   on the desktop, an attached console). The W12 native matrix must be run on an aligned `windows-11`, and only
   `winerror` 5 counts as a denial:
   - NEGATIVES: user-only, Users-read, logon-read, Everyone-read and Authenticated-Users-read files, the
     interactive desktop, and a bundle-entry `WRITE_DAC`;
   - POSITIVES: the held input, the bundle node and addon, the system-DLL closure and the private desktop.
   **Still release blockers, exactly:**
   - **2b network:** a restricted token does not confine the network, and loopback was delivered natively in Q3.
     (c) adds no network control.
   - **2c NT-debugger mediation** of the unmodified provider's by-path opens (repeated opens, the delete
     lifecycle, `codegraph.lock`; W11): not implemented. Without it the selection is not enforced, and the actual
     CodeGraph positive cannot run.
   - **2d a broker protected from birth:** not possible unprivileged. The broker's process object is created by
     the user's shell with the default DACL before any broker code runs.
4. **Test runs (detached, aarch64 DEV).** Windows units together with `test_source_intelligence_platforms`:
   dev1 85 OK, dev2 90 OK, dev3 93 OK, dev4 98 OK (2 skips each; platform-gated). Raw evidence is under
   `raw/native/q5/`.
5. **Pins.** C2 HEAD is `717e70b6d` (clean). Against Q4's HEAD pins only `source_intelligence_windows` changed
   (`edfc2cbb` → `f0ded6ac`; mock/model-only code). No native cell covers it.
6. **The ONE union re-pin of this batch** (the production pin changed: `source_intelligence_windows`).
   - The previous raw tree (manifest `d5a16179`) is archived as `raw-archive/union10-d5a16179`, together with its
     manifest copy; all 718 of its raw rows verify there.
   - `raw/native/q5/` adds the postlin runs (the INVALID first run and the corrected run), the sync diagnostic, the
     four Windows DEV unit runs and `repin.sh`.
   - `run_all.sh` (unchanged, `8d7f1672`) returned rc 0 in 52.7 s at C2 `717e70b6d` (clean) and c2b `1577ad112`.
   - P11 plain is 15/19 and git 18/24, at PARITY. Its source pin differs from Q4 ONLY in `source_intelligence_windows`
     (`edfc2cbb` → `f0ded6ac`).
   - P3–P10 summaries equal the archived pass except run-variant fields: P4 escape stdout and timeline, P8
     publication paths and readiness, and the P9 sealed-DB digests and publications.
   - **The manifest after this re-pin is `SHA256SUMS`
     `1ca63513620c09fb13f219229f4440c72dd071c6292f8b1c99b29c9192e83e11` (2854 files under `raw`, `raw-archive` and
     `scripts`, excluding `__pycache__`; `-c` OK).** No harness script changed.
7. **After the re-pin (NOT in the union; no second re-pin).** Codex's pure-policy counter
   (`B/codex-c2-win-candidate-c-policy-admission-counter.json`) found that `candidate_c_refusals` admitted three
   plans: a World ACE added to the default DACL, a Users GA ACE added to the desktop, and an empty default DACL.
   - **Repair.** It now admits ONLY the exact canonical plan, comparing the token AND the station/desktop whole.
   - **Same-user gap (OPEN).** The default DACL and the station/desktop must grant the USER SID, which same-user
     peers share. So provider-created named sections, events and IOCPs, and the desktop's `WRITE_DAC`, are NOT shown
     protected; that needs native controls or mediation.
   - **2c scope.** 2c must cover the selected-input opens and every namespace and IPC, not only the output SQLite
     paths.
   - **Pins and run.** C2 HEAD moves to the commit after `717e70b6d`, and `source_intelligence_windows` moves
     `f0ded6ac` → `421af284`. The union P11 pin (`f0ded6ac`) does not cover HEAD. DEV5 ran 98 OK (2 skips);
     its raw output is outside the union, in `tmp/c2-q5-raw-post/`.

**Batch Q6 (2026-12-01): native x86 dispatch-consumer binding on the P8 applied database.** Nothing is
qualified. `X86_64.qualified` and both `SUPPORTED_ARCHITECTURES` tuples are unchanged; C2 stays on HOLD. No
Windows work: `windows-11` is still MISALIGNED and was not touched, and no Windows source changed.

1. **Refusal attribution narrowed (test only; `bb9447500`).** `test_source_index_dispatch_consumer_binding.py`
   no longer counts the generic `project.source_intelligence_command_failed` (production never raises it), and
   no longer counts a code alone. A refusal counts only when its code AND its exact production message are a
   database or custody cause:
   - `database_changed` (every site is a change of the database itself);
   - the staging/scratch-custody messages of `snapshot_unsafe` (never a source-file shape);
   - the database's own SQLite shape, integrity, sidecar or snapshot messages of `unhealthy`.
   A `CliFailure` counts only through the typed `ProjectSourceIntelligenceError` it was raised from. The generic
   "command failed" provider failures, "produced no database", a reindex requirement, the unsupported-environment
   classes, source-snapshot changes and a fallback for any of these NEVER count. A PREFERRED `unavailable`
   fallback is attributed from the SAVED provider failure (an observation-only `sync` wrapper that re-raises
   unchanged), never inferred from its code. Three provider-free tests cover the attribution, including a drift
   guard that every admitted message is a production message. The module's peer mutations are stated as MODELED
   (in-process).
2. **Native x86 cell (`ubuntu-26.04-x86-nvidia`, aligned by `litai worker align --all`; workspace
   `c2q-x86-q6`; frozen candidate `bb9447500`, clean).** `x86q.py p8real postlin` keeps the P8 postlin flow and
   verdict unchanged (`POSTLIN-PARTIAL-NEXT-OPERATION-OPEN`: the contained check does not bind the committed
   identity). It then runs the dispatch consumer on the SAME applied database, exactly as the P8 post-commit
   peer write left it (raw sha256 equal before and after setup):
   - the REAL `create_execution_dispatch_request` binds EXACTLY the consumed snapshot (returned identity ==
     independent sha256 of the snapshot bytes == `source_index_identity`), and the matching result of the
     round-tripped request is ACCEPTED;
   - a SEPARATE peer PROCESS (`peer8.py sqlmark`, a sibling of the protected owner, neither its parent nor its
     child) commits one SQLite marker row on the live database path;
   - the next request binds a NEW snapshot, request and authority identity; the bound snapshot independently
     carries the peer's row; the OLD result is REFUSED (`execution.dispatcher_request_mismatch`); the matching
     result is ACCEPTED. No provider failure and no fallback occurred.
   - **Runtime provenance (Codex, before the freeze).** The configured Case A runtime is the reviewed chain: the
     cell's own `derive_case_c` binding is bound under the workspace prefix and is IDENTICAL to ccheck's (identity,
     loader, launcher, every file row), and every one of the 1321 regular members of the reviewed linux-x64 tgz
     `42da3e08` equals the active runtime tree. A version string plus a shim digest is not relied on.
   - **Seams and setup (disclosed).** The fixture seam; a FICTIONAL fixed `plan_from_args` plan; an implicit local
     worker; a local handler returning a prepared result; observation-only snapshot and `sync` wrappers. SETUP:
     the P8 fixture configures only the project-maintenance stage, so the manifest's source-generation stage is set
     to REQUIRED and `components/app` is created; the database is not touched by the setup.
3. **Pins.** The verifier requires ONE 12-module pin across the cells, equal to the frozen local pin: the Q4b nine
   (including `adapters/evidence_staging.py` `db07abeb`), plus `cli/execution_workers.py` `3ac934de`,
   `adapters/execution_dispatch.py` `e8f907c6` and `contracts/execution_dispatch.py` `8f9e1abf` (where
   `request.identity` and `authority_identity` are implemented). `source_intelligence_windows` is `421af284`.
   The proof module `926f7630` equals the frozen module.
4. **Native result.** p8real-postlin rc 0 (peer rc 0), ccheck rc 0, the custody units OK, and the dispatch proof
   module natively 11 run / 30.327 s / OK with NO skips (REQUIRED and PREFERRED real-CodeGraph classes; its eight
   evidence files re-derived). The strict verifier: the native `verify.json` carries 48 semantic assertions, all
   PASS (50 in the local re-run, which adds the two frozen-pin and proof-module equality checks), 0 failures; it
   exits 2 by design for two OPEN items (the contained-check postlin item above, and Codex review of this cell),
   and `run_q4.sh` then exits 3 (not qualifying). QUALIFYING is false.
   - **Codex independent review (`B/codex-c2-q6-native-dispatch-independent-review.json`, 78 checks, 0
     failures):** the raw manifest hashes; all 12 module pins and the proof module SHA against the frozen
     `src.tar`; continuity of a SEPARATE sibling peer process on the SAME applied P8 database; the marker in the
     consumed snapshot and the snapshot binding; the new request and authority identities; exact refusal of the
     stale result and acceptance of the current one; the configured shim, the derive chain and the reviewed
     1321-member runtime (the only whole-dict difference is ccheck's `argv_prefix` against the dispatch
     `bundle.prefix`; every shared chain field is equal). Native units 13/13 and dispatch 11/11, no skips.
     **This NARROW consumer proof CLOSES the next-operation consumer gap.** It is NOT architecture or release
     qualification: `X86_64.qualified` and the supported-architecture flags stay false, and the historical
     top-level `POSTLIN-PARTIAL-NEXT-OPERATION-OPEN` verdict stays on record. The fixture plan, the local result
     handler and the REQUIRED setup seam stay explicit.
5. **Not claimed.** No qualification, no published-1.3.1 journey and no full-union or release claim. The Q5 first
   dispatch run (`c553a3a12`) stays on record as INVALID control evidence.
6. **The ONE union re-pin of this batch** (it also covers `source_intelligence_windows` `421af284` from Q5 item 7,
   which the `1ca63513` pin did not).
   - The previous raw tree (manifest `1ca63513`) is archived as `raw-archive/union11-1ca63513`, with its manifest
     copy; all 760 of its raw rows verify there.
   - `raw/native/q6/` adds the native pull (`x86-q6-pull`, its sums, launch, setup, manifest and local verify), the
     expected pin, both alignment reports (the first attempt ran outside a project and crashed; kept), the pre-Q6
     harness, the four aarch64 DEV runs and `repin.sh`. `scripts/x86/` carries the Q6 `peer8.py`, `run_q4.sh`,
     `verify_x86.py`, `x86q.py` and `q4-dispatch.sh`.
   - `run_all.sh` (unchanged) returned rc 0 in 54.8 s at C2 `bb9447500` (clean) and c2b `4eaf3f39e`. P11 plain and git
     are at PARITY; their source pin differs from the archived pass ONLY in `source_intelligence_windows`
     (`f0ded6ac` → `421af284`). P3–P10 summaries equal the archived pass except run-variant fields (pids, timelines,
     P4 escape stdout, P8 publication paths, P9 sealed-DB digests).
   - **The manifest after this re-pin is `SHA256SUMS`
     `162205f15f6c4c41a490b967b5e2fb9dae734f6fc60e184b979de849b5af5abe` (3763 files under `raw`, `raw-archive` and
     `scripts`, excluding `__pycache__`; `-c` OK).** This is integrity of the archive only, not a full-union or
     release claim.

**Batch Q7 (2026-12-01): Windows 2c/2b/2d source and design, and the next native W-matrix.** Nothing is
qualified. `X86_64.qualified` and both `SUPPORTED_ARCHITECTURES` tuples are unchanged; C2 stays on HOLD.
`windows-11` is still MISALIGNED: no cleanup, no hand repair and no dispatch were made, so nothing in this batch
ran on Windows. Darwin C6 stays on HOLD. Everything below is mock- or model-tested on aarch64.

1. **Source** (`pl-content-wt-c2` `345ae576c`, on `bb9447500`; repaired at `9094fcb5e`, see item 8). The new
   module `src/literate_ai/source_intelligence_windows_nt.py` (`9000c148…9696`, then `a4a111d4…1159`) is
   imported by no production module.
   `require_windows_support` still refuses typed. The pinned modules are unchanged, including
   `source_intelligence_windows` `421af284`, so the union was NOT re-pinned. The new module is OUTSIDE the P11
   pin; it is recorded here by sha256, and the next native batch's re-pin adds it.
2. **2c NT namespace/output mediation, compatible with the UNMODIFIED CodeGraph 1.6.2 (IMPLEMENTED-UNQUALIFIED:
   the decision core and the debug-loop protocol).**
   - **Mechanism.** B is P's debugger (`DEBUG_ONLY_THIS_PROCESS`), and P is suspended and assigned to the job.
     At CREATE_PROCESS, before any P instruction runs, B arms `int3` on each mediated ntdll stub. It arms a stub
     only when P's 16-byte head equals B's own and starts with `mov r10, rcx`; otherwise it refuses before
     resume.
   - **Answering a hit.** B decodes the call from the x64 registers and stack, using the same offsets the
     observation-only `ntobserve.py` used natively in W11. It reads `OBJECT_ATTRIBUTES` through the creator's
     handle; unlike Linux fact 3, the Windows gate is not symmetric for the creator. It then either:
     - **answers:** writes the handle, the `IO_STATUS_BLOCK` and any attribute block, then returns from the
       stub (`rax` = NTSTATUS, `rip` = [rsp], `rsp` += 8), so the system call never runs; or
     - **continues** a reviewed class into the kernel (`r10` = `rcx`, `rip` = stub + 3).
     Debug events stop every thread, so one answer is in flight.
   - **Outputs: every W11 observation is served from held objects.**
     - `codegraph.db` (3 opens) and `-shm` (4): each open duplicates the ONE held share-READ object (the Windows
       ADDFD). It carries data access only, never `DELETE`, `WRITE_DAC` or `WRITE_OWNER`. A fresh open with no
       other live served handle resets the shared cursor. A concurrent open is admitted only for the four SQLite
       names, which use positioned I/O; for any other name it is a sticky refusal.
     - **Dispositions.** `SUPERSEDE`, `OPEN`, `CREATE`, `OPEN_IF`, `OVERWRITE` and `OVERWRITE_IF` are emulated
       with the exact `Information` codes. A truncating open while the object is open is sticky.
     - **Delete lifecycle.** A `DELETE`-intent open gets a handle WITHOUT `DELETE`. B serves
       `FileDispositionInformation[Ex]` itself:
       - POSIX semantics and `NtDeleteFile` RETIRE the held object: B renames it, by its held handle, into the
         broker's private retired directory. Open handles keep working, a recreate gets a FRESH object, and the
         retired object stays held until shutdown.
       - Classic semantics mark the object delete-pending (`STATUS_DELETE_PENDING`) until a handle census, which
         re-identifies each served value at that moment, finds no live handle.
       - Rename and link on a namespace handle are sticky refusals.
     - `codegraph.lock` (create, reopen, delete) and `.gitignore` are served too, and never published.
     - `NtQuery[Full]AttributesFile` is answered from the table and the held handle.
   - **Inputs (the selected-input opens).** Each open is a FRESH read-only reopen RELATIVE TO THE HELD PARENT
     handle, so each open has its own cursor. The reopen's file id must equal the staged id, and it is duplicated
     into P with `DUPLICATE_CLOSE_SOURCE`.
     - Write intent gets `STATUS_ACCESS_DENIED`, and is not sticky.
     - A relative open's `RootDirectory` is identified at the moment of the call. B duplicates it out of P and
       reads its file id: the Windows fd identity oracle.
     - The virtual `HOME`/`TEMP` roots answer absence (W11's `~/.codegraph/telemetry.json`).
     - A read/execute open directly in `System32` CONTINUES, enforced by the kernel and the token.
   - **Every other path is a STICKY refusal:** unreviewed paths, `FILE_OPEN_BY_FILE_ID`, alternate data
     streams, 8.3 aliases, `.`/`..` components, trailing dots or spaces, and an unidentified `RootDirectory`.
   - **Namespaces and IPC (closes candidate (c)'s same-user named-object gap in design).**
     - A NAMED event, mutant, semaphore, section, timer, IOCP, job, directory, symbolic link, key or keyed
       event is a sticky refusal, unless it is a reviewed read-only open with a per-kind access mask: a
       `\KnownDlls` section (query and map read/execute, never `MAP_WRITE`), the KnownDlls link, or the
       session's `BaseNamedObjects` directory.
     - ANONYMOUS objects (libuv's IOCPs, events, SQLite's unnamed `-shm` mapping) continue. They have no name,
       so a peer could reach them only by `DuplicateHandle` out of P, which W6 denied natively.
     - ALPC/LPC other than the session's CSR `ApiPort`, process creation, and opening another process or thread
       are sticky refusals.
   - **Candidate (c) revision 2** (additive; (c) itself is unchanged).
     - **Default DACL.** The token's default DACL is `D:P(A;;GA;;;SY)(A;;0x100000;;;OW)`: SYSTEM, plus an
       explicit OWNER RIGHTS ACE granting SYNCHRONIZE only. (The first form, SYSTEM-only, left the shared
       owner's IMPLICIT `READ_CONTROL|WRITE_DAC`; Codex finding 6, repaired in item 8.) Under (c), the
       provider's worker THREADS (V8, libuv) got a user-GA DACL. **Compatibility is OPEN:** a pseudo-handle's
       access (`GetCurrentThread`) is governed by the thread's security descriptor, so P's own pseudo-handle use
       and own-object reopens may fail under this DACL. That is the native W15-own-thread-reopen item, and it is
       never fixed by a peer grant. A same-user peer could then `OpenThread(THREAD_SET_CONTEXT)` a worker by id
       and write the output through P's own handle. That is a NEW gap this batch found in (c), and c2 closes it
       in design.
     - **Token object.** The provider token object gets `TOKEN_QUERY` only for OWNER RIGHTS, the user and
       RESTRICTED, so a peer cannot use `TOKEN_ADJUST_DEFAULT` to re-open the default DACL.
     - **Station and desktop.** They carry an OWNER RIGHTS ACE with the same minimal rights as RESTRICTED. This
       removes the owner's implicit `WRITE_DAC` (the (c) desktop `WRITE_DAC` gap).
     - `candidate_c2_refusals` admits only the exact canonical plan.
   - **Why authenticity does not depend on interception completeness.** An unmediated output open reaches the
     kernel, and the held share-READ object with its protected DACL refuses it (32/5; W9 natively). Input
     SELECTION and the network DO depend on it, beyond what the token enforces. Code that issues `syscall`
     directly bypasses the stubs. W13-raw-syscall-outside measures the kernel layer alone.
   - **Tests.** `tests/critical/test_source_intelligence_windows_nt.py` (`6fe24d2c…`): 38 run, OK. These include a
     replay of the exact W11 access/share/disposition/option values. With `windows_bundle` and `platforms`:
     136 run, 2 skipped, OK (`tmp/c2-q7-raw/dev1.log`, outside the union).
   - **NOT implemented:**
     - the Win32 `DebugPorts` and `MediationPorts` (`source_intelligence_windows_nt.py:384`, `:828`);
     - the wiring into `WindowsBroker.run`, which still refuses at `source_intelligence_windows.py:940`;
     - a per-open byte-range-lock `Key` (design only; W13-lock-semantics);
     - the reviewed `System32` and KnownDlls tables are NOT complete. W11's filter (`codegraph`) hid every
       selected-input and system open, so W13-census must enumerate them before any table grows.
   - **NEW FINDING (Q5 custody, not implemented).** `stage_bundle` holds each file's CREATING handle with
     `GENERIC_WRITE` (`source_intelligence_windows.py:1354`) until release (`:609`–`:615`). Any later open that
     does not share WRITE then fails with sharing violation 32. That includes the kernel's image open of
     `node.exe` and `LdrLoadDll` of `codegraph-kernel.node`, so the held bundle as written CANNOT be executed.
     - **Design repair.** Grant by the creating handle, then hold a read-only replacement (`GENERIC_READ|DELETE`,
       share READ) and close the creator. This needs a DACL with no user write and OWNER RIGHTS RC.
     - **Consequence.** Revocation by handle is then impossible (no `WRITE_DAC` remains), so release becomes a
       delete by the held handle instead of revoke-and-retain.
     - **Control.** Unexecuted, and owed as W13-bundle-image-load.
3. **2b network confinement without admin, firewall changes or new principals.**
   - **Mediation layer: IMPLEMENTED-UNQUALIFIED.** `\Device\Afd` endpoints, Tcp/Udp/RawIp/Ip, Nsi, Mup and
     `\??\UNC` are outside the namespace and refuse sticky. So do RPC and ALPC to services (DNS, WinHTTP), and so
     does an AFD open by any path. This layer is COOPERATIVE: a direct `syscall` bypasses it.
   - **Kernel layer: feasibility UNKNOWN; no claim.**
     - The 2a and (c) restricting-SID check may deny an AFD endpoint open, but only if AFD applies its device
       DACL to namespace opens. Q3's loopback success ran with RestrictedSids 0, so it says nothing about this.
     - Public sources consulted do not settle it: Chromium's broker-delegated socket creation concerns
       AppContainer loopback.
     - W14 rows decide it, counting only `RtlNtStatusToDosError == 5`.
   - **Job objects, Low IL and process mitigation policies:** none of these confines sockets (net rate control
     is egress shaping only).
   - **AppContainer:** a kernel-enforced, WFP-default network block (including loopback) that needs no admin. It
     is a NEW PRINCIPAL (a package SID), so it is a PROPOSAL only and needs the user's authorization.
   - **Exact finding:** there is no kernel-enforced network confinement under existing authority unless W14
     shows the restricted-token AFD denial. Otherwise 2b is INFEASIBLE without a new principal (AppContainer) or
     admin (WFP/firewall).
4. **2d a broker protected from birth: INFEASIBLE ON THE REVIEWED LAUNCH PATH (the CLI started by the user's own
   unelevated shell) without elevation, a separate account or Microsoft PPL signing (release blocker).** It is
   NOT proven infeasible for every conceivable launch arrangement.
   - **Rigorous reason.** Every process the user's shell starts carries the default DACL. A same-user Medium
     peer can open the CREATOR with `PROCESS_ALL_ACCESS` before it acts, because Windows has no Yama-like
     same-user restriction. The peer can then run code in the creator, or duplicate the creator's full-access
     handle to a protected child during the window between `CreateProcess` and the handle's reduction.
   - **Three things remove the window, and none is within existing authority:**
     - a High-IL creator chain, where NO_WRITE_UP and NO_READ_UP deny Medium peers (this needs elevation);
     - a separate account (a new principal);
     - PPL, which needs a Microsoft-issued protected-process signature. That is UNRELATED to the denied K0
       release-key creation; it was never requested and nothing here retries K0.
   - **Partial mitigation (IMPLEMENTED-UNQUALIFIED as a plan and witness).** `protected_relaunch_plan`:
     - the creator protects its own DACL and default DACL (the same SYSTEM plus OWNER RIGHTS SYNCHRONIZE form);
     - it relaunches the owner as O' with protected process and thread descriptors;
     - it reduces its creator handles to SYNCHRONIZE plus limited query.
     O' then witnesses its DACL, its default DACL, no debug port and the reduction before any custody
     (`relaunch_witness_refusals`). This removes every LATE peer, the class W6 denied natively for P. The
     residual is exactly the early-handle window (W15-early-peer-window, which is EXPECTED to show it).
5. **The native W-matrix for the next pass** (`W_MATRIX`, `w_verdict`, one batch on an aligned `windows-11`).
   - **Rules.** Only `winerror` 5 counts as a denial. Every outside path is EXPLICIT (`require_outside_path`:
     absolute, a drive path, not under the run workspace). Observer rows pass only on literal substrings (the
     loopback row requires the broker's `CONTROL-NET` and forbids `PROVIDER-NET`, so a dead listener never
     passes).
   - **W13 (2c):**
     - an UNFILTERED census;
     - the integrated init and status/sync positives at parity;
     - peer write of the db and the WAL, peer duplication out of P and out of B, peer thread hijack, peer token
       adjust, peer debug attach;
     - an outside read, mediated and by raw syscall;
     - a named event;
     - the delete lifecycle;
     - lock independence;
     - the bundle image load.
   - **W14 (2b):** AFD under the c2 token and under the 2a token, loopback, DNS ALPC, the mediated AFD.
   - **W15 (2d):** a late peer on O', a late peer through the reduced creator handle, own-thread reopen
     compatibility, and the early-window residual. Two FULL peer-chain rows (on a P worker thread and on an O'
     worker thread): owner readback (owner = the user, OW ACE present), then the peer's `WRITE_DAC` open,
     `SetSecurityInfo` and `THREAD_SET_CONTEXT` open, each ATTEMPTED and FINISHED with its literal winerror, and
     the thread DACL unchanged. A direct `SET_CONTEXT` negative alone never passes.
   - **W12 additions for c2:** desktop `WRITE_DAC` and default-DACL readback.
   - **Carried forward:** W12, the W10 corrected harness, and 2a's native run.
6. **Windows rows after Q7:**

| Item | State | Dependency / next step |
|---|---|---|
| Output objects (held share-READ, duplicated) | IMPLEMENTED-UNQUALIFIED; native W9 COMPONENT PASS | W13 integrated positive |
| 2c NT mediation: decision core, debug-loop protocol | IMPLEMENTED-UNQUALIFIED (mock) | item 10: Win32 ports and wiring IMPLEMENTED-UNQUALIFIED, NEVER EXECUTED; W13 |
| 2c named objects / IPC (same-user gap) | IMPLEMENTED-UNQUALIFIED (mock), sticky refusal | W13-named-event, W13-census |
| Candidate (c) revision 2 (default DACL, token object, desktop OWNER RIGHTS) | IMPLEMENTED-UNQUALIFIED (plan), NOT WIRED | W12 c2 rows, W13-peer-thread-hijack, W15-own-thread-reopen |
| Bundle custody (Q5) | IMPLEMENTED-UNQUALIFIED; DEFECT found (creating write handle blocks image load) | item 10: two-hold seal IMPLEMENTED-UNQUALIFIED (share-rule model); W13-bundle-seal-share, W13-bundle-image-load |
| 2a input confinement | IMPLEMENTED-UNQUALIFIED, insufficient | superseded by (c)/c2 + 2c; native W10/W12 |
| 2b network, mediation layer | IMPLEMENTED-UNQUALIFIED (cooperative) | W14-mediated-afd |
| 2b network, kernel layer | DESIGN-ONLY (unknown) | W14 AFD rows; otherwise INFEASIBLE without a new principal (AppContainer) or admin |
| 2d protected relaunch | IMPLEMENTED-UNQUALIFIED (plan + witness), NOT WIRED | W15 |
| 2d protected from birth | INFEASIBLE on the reviewed launch path without elevation, a separate account or Microsoft PPL signing (unrelated to K0) | release blocker |

7. **Pins.** C2 HEAD is `345ae576c` (then `9094fcb5e`, item 8). The pinned modules equal the Q6 union pin. The union manifest stays
   `162205f1` (3763 files), and there was no re-pin: no proof script or pinned production module changed. The
   new module and its test are listed in this section and in BATCH-PLAN.
8. **Repair batch (`9094fcb5e`; Codex `B/codex-c2-q7-nt-decision-counters.json` on `9000c148`, plus policy
   finding 6; MOCK decision and verifier defects; Codex made no Windows call and no exploit claim).**
   1. The device-path branch now applies the drive branch's component rules: `..`, `x:stream` and `X~1.DB`
      refuse.
   2. A system-image open continues only with `FILE_OPEN` and read/execute access. `MAXIMUM_ALLOWED`,
      `FILE_OPEN_IF` and write or generic-all access refuse sticky.
   3. A disposition outside the six valid `NtCreateFile` values refuses sticky (`STATUS_INVALID_PARAMETER`) and
      creates nothing.
   4. `NtClose` is now mediated and removes the served entry. Every served-entry use re-checks the live
      identity, so a closed and reused handle value never retires the database (also when the close was not
      observed).
   5. Negative observer rows require ATTEMPTED and FINISHED evidence plus the literal `winerror=5` result
      (W14 loopback, W13 outside read and named event, W14 mediated AFD). Absence alone fails.
   6. The c2 and relaunch default DACLs carry the explicit OWNER RIGHTS ACE (SYNCHRONIZE only), and the full
      peer-chain W15 rows were added (item 5).
   Scope wording is corrected in items 4 and 6 above. Tests: the NT module has 48 run, OK; with `windows_bundle`
   and `platforms`, "146 run, 2 skipped, OK, 0.330 s, RC 0" (`tmp/c2-q7-raw/dev2.log` `b7a69217…`). The module sha256 is now
   `a4a111d40612904b6002e294af1160c9f3f5dcd5ae6e42ad68d1d4619c481159` and the test sha256 is
   `8d623baab0b68dc838c564657cbed28a9fa60b6ecf857e04a68ae064ce5652c2`. The pinned modules are unchanged
   (`source_intelligence_windows` `421af284`), so there was no re-pin. The Win32 ports are now at
   `source_intelligence_windows_nt.py:394` (`MediationPorts`) and `:868` (`DebugPorts`), still NOT
   IMPLEMENTED.
9. **Codex replay of item 8** (`B/codex-c2-q7-repair-replay-and-status-boundary-counter.json`; 10 narrow MOCK
   checks, 0 failures). Items 1–4 and 6 are FIXED at mock scope. Finding 5 had a remaining verifier gap: the
   substring `WINERROR=5` also matched 50 and 500. Repaired at `eb1a24d1d`:
   - every status is a FIELD `NAME=VALUE` that must occur EXACTLY ONCE as a whole token, so a repeated or
     conflicting status fails;
   - an integer expectation is a NUMERIC comparison of a strictly ASCII-decimal value: 50, 500, 10013, `5x`,
     `-5` and empty all fail;
   - the default-DACL readback is an exact-equality field;
   - marker literals are whole tokens.
   The overstated pseudo-handle sentence was removed, and compatibility is OPEN (item 2). Module
   `23821f7c805889e15331107b4d7ef340651a5be228e6c5fc8727756eb6afe11b`, test
   `243c4948aa0ffa68308910fe8fc9c7f240002e986a9895636b7efb633cf1a9f0`. Tests: the NT module has 51 run, OK;
   the three suites give "149 run, 2 skipped, OK, 0.256 s, RC 0" (`tmp/c2-q7-raw/dev3.log` `675b7c9d…`). The
   pinned modules are unchanged, so there was no re-pin. Finding 5's closure awaits Codex's replay of this
   repair.
10. **The native bridge, written and never executed** (`a4b795b8d`, then `9d708f0d2`). Codex's replay
    `B/codex-c2-q7-exact-status-repair-replay.json` closed finding 5 narrowly; the six-finding repair batch is
    CLOSED at MOCK/source scope only. Nothing here ran on Windows, because worker cleanup is not authorized.
    - **Win32 ports (IMPLEMENTED-UNQUALIFIED, NEVER EXECUTED).**
      - `Win32DebugPorts`: debug events, exact-count memory access and stub heads, and an aligned x64 CONTEXT
        round trip that preserves every byte it does not mediate. It NEVER calls `OpenThread` (Codex native-port
        review): it caches the debugger-granted `hThread` of CREATE_PROCESS and CREATE_THREAD events by thread
        id, and forgets it on EXIT_THREAD and EXIT_PROCESS without closing it, because the system owns it.
      - `Win32MediationPorts`: relative `NtCreateFile` with reparse points not followed; output objects created
        share READ with the protected DACL, plus DELETE on the broker's own handle so it can retire them;
        duplication into P; the identity oracle by duplicating out of P; truncate, cursor reset, retire by
        `FILE_RENAME_INFO`, and the attribute answers.
      - Evidence is fake-DLL layout and call order only. The fake now DENIES `OpenThread`. The tests cover the
        initial thread, a worker, thread exit and thread-id reuse.
    - **Wiring (IMPLEMENTED-UNQUALIFIED).** `MediatedWindowsBroker` runs: job, the c2 token,
      `CREATE_SUSPENDED|DEBUG_ONLY_THIS_PROCESS` (the new `WindowsLaunchPlan.creation_flags`, default 0), assign
      (on failure, terminate and witness), resume, the debug loop, active-zero, then the census. It ALWAYS ends
      in a typed refusal: `provider_refused` on a sticky refusal or a non-zero exit, otherwise
      `confinement_unavailable` for 2d. It never reads an output. `require_windows_support` still refuses, and
      the flags are unchanged.
    - **Bundle image-load defect: REPAIRED in source (UNQUALIFIED), with two holds and never DELETE.**
      - The first repair asked for `GENERIC_READ|DELETE` while the share-READ creating handle was live. That is
        sharing violation 32 (Codex `codex-c2-bundle-seal-delete-sharing-counter`).
      - **Create.** The file is created holding only a SECURITY hold (`READ_CONTROL|WRITE_DAC|SYNCHRONIZE|`
        `FILE_READ_ATTRIBUTES`). That is no data access, so it takes no part in sharing.
      - **Write.** A writer is opened relative to the held parent with share READ, which proves no other writer
        exists at that moment. It writes, sets EOF and reads the bytes back.
      - **Seal.** Through the security hold, the broker sets the sealed DACL `D:P(A;;RC;;;OW)(A;;FRFX;;;<user>)`
        plus the RESTRICTED read grant: no user write and no DELETE. It then opens the read-only data hold
        (`GENERIC_READ`, share READ|WRITE) WHILE THE WRITER IS STILL OPEN, and only then closes the writer.
      - **Release.** Revoke by the security hold, close both holds, retain the stage.
      - **Share-rule model** (`share_violation`). Replaying the EXACT old and new argument tuples: the old flow
        gives 32 at both the seal and the image load; the new flow passes; a peer DELETE open gives 32.
      - **Stated residual.** Between the create and the writer's open, the pre-seal DACL lets the user write.
        The default stream is fully overwritten, EOF set and read back. A named stream is refused by 2c.
      - Native rows: W13-bundle-seal-share and W13-bundle-image-load.
    - **System32 table.** `SYSTEM32_REVIEWED_DIRECT_IMPORTS` holds the direct imports of the reviewed win32
      tgz (`2d971d24`): node.exe `b3094d0b` and the addon `45ece7c1`. `pe_direct_imports` parses them as data
      only, and an opt-in test re-derives the table from the tgz exactly. API-set names are excluded. An
      unlisted System32 image is a sticky refusal: the transitive closure comes only from the W13 census,
      after review.
    - **Tests.** `fcntl` is now imported only inside the POSIX-only test. The detached focused run (windows_nt,
      windows_bundle, platforms, qualification_entry, opt-in tgz) gave "195 run, 2 skipped, OK, 16.639 s,
      RC 0" (`tmp/c2-q7-raw/dev5.log`).
    - **sha256.**

      | File | sha256 |
      |---|---|
      | `source_intelligence_windows_nt` | `f0f9d32f02e8d8b22aeaf15348cb2a31c60557ddc6cfc2ce20d900f1dfba8983` |
      | `source_intelligence_windows` (`421af284` →) | `33e0c47712ed5a1fb49a87788f622f20e6321373bb8134f7b9b0f99e4be07a95` |
      | NT tests | `241ceafe…` |
      | bundle tests | `6f94609d…` |

    - **Union.** A pinned module (`source_intelligence_windows`) changed, so the union P11 pin (`421af284`) NO
      LONGER COVERS HEAD. The ONE re-pin, which also adds `source_intelligence_windows_nt` to P11, is deferred
      until Codex's review of the native bridge closes, so no second re-pin is needed. Manifest `162205f1` is
      unchanged.
    - **Still NOT implemented:**
      - the private window station/desktop creation (implemented in item 11);
      - the reviewed transitive System32/KnownDlls tables (W13 census);
      - a per-open byte-range-lock Key.
11. **Codex native-call review of `9d708f0d2`, repaired at `4b6ea1334`** (source review only; UNQUALIFIED;
    nothing executed on Windows). Before this repair, the c2 wiring existed only in the plan. It is not called
    complete until the native read-backs pass.
    - **Token.** `Win32Ports.restricted_token` now APPLIES the c2 policy:
      - the default DACL, through `SetTokenInformation(TokenDefaultDacl)`;
      - the token object's protected DACL, through `SetKernelObjectSecurity` with `PROTECTED_DACL`.
      It then READS BOTH BACK: the exact ACL bytes of `TokenDefaultDacl`, and through `GetKernelObjectSecurity`
      the object's ACL and its protected flag. On any mismatch it refuses and closes the token. A half policy
      refuses, and the 2a spec is unchanged.
    - **Desktop.**
      - `create_private_desktop` CREATES the per-run window station (`CWF_CREATE_ONLY`, so it never attaches
        to an existing, possibly peer-created station) and its desktop, with the c2 protected descriptors.
      - It switches the process window station only around `CreateDesktopW`, and restores it on every path.
      - It WITNESSES both objects by handle: names, exact DACL bytes and the protected flag. On any mismatch
        it closes both.
      - `WindowsLaunchPlan.desktop` binds `lpDesktop`, and `create_suspended` passes it.
      - The `PrivateDesktop` custody is held through the run and closed after it.
    - **Plan check.** `MediatedWindowsBroker` validates the FULL canonical c2 plan BEFORE any desktop, job or
      child exists:
      - the job, UI and active-process limits;
      - the process and thread SDDL;
      - the token and the desktop spec, compared whole;
      - `lpDesktop`;
      - the creation flags: only `DEBUG_ONLY_THIS_PROCESS|DETACHED_PROCESS|CREATE_NO_WINDOW` is allowed, and it
        is the only set that passes through;
      - inheritance, which must be stdio only.
      There is no fallback to 2a or to `WinSta0`.
    - **Tests.**
      - Positive fixtures carry the real canonical SDDL.
      - 15 negatives refuse with no port call: empty or wrong SDDL; the 2a, (c) and SYSTEM-only tokens; the
        interactive or another run's desktop; the flags, limits and inheritance.
      - The REAL `Win32Ports` token, desktop and `create_suspended` paths run against a recording fake-DLL
        kernel. What is applied equals what is read back. An ignored default DACL refuses, and so does a
        tampered desktop DACL. The window station is restored on every path, and unlisted flags are dropped.
    - **Native rows still owed:** W12-token-default-dacl-c2, W12-desktop-write-dac-c2, and the
      private-desktop positive.
    - **Run and sha256.** Focused, detached: "203 run, 2 skipped, OK, 22.344 s, RC 0"
      (`tmp/c2-q7-raw/dev6.log` `d4060f6d…`).

      | File | sha256 |
      |---|---|
      | `source_intelligence_windows_nt` | `04c5cee4d465595a9334ae36c238f88fcb3d7601a1cf8a469023ea63be7141c9` |
      | `source_intelligence_windows` | `94414faf482a23cbe339c9af15d523d278ac069a587103e9960734d2c564bc6a` |
      | NT tests | `e408377e…` |

    - **Union.** The P11 re-pin stays DEFERRED until Codex closes the bridge review, and the union does not
      cover HEAD.
12. **Codex access-mask counters, repaired at `e0c44a028`** (source and documentation review only; UNQUALIFIED).
    - **Station handle.** `WINSTA_ALL_ACCESS` (`0x37F`) carries no READ_CONTROL, so the DACL read-back would fail
      with 5. The handle now gets READ_CONTROL, `WINSTA_READATTRIBUTES` (for `UOI_NAME`) and
      `WINSTA_CREATEDESKTOP` (for `CreateDesktopW`).
    - **Desktop handle.** It gets `CreateDesktopW`'s OWN documented prerequisites: `DESKTOP_CREATEWINDOW`, plus
      `READOBJECTS|WRITEOBJECTS` because READ_CONTROL is requested. The first repair's `0x20001` was invalid.
    - **No security-change rights.** Neither broker handle carries WRITE_DAC or WRITE_OWNER, and the peer DACLs
      are unchanged.
    - **Fake boundary.** The fake now records each handle's opened rights and checks them on every security,
      query, creation and duplication call, plus `CreateDesktopW`'s own mask prerequisites. Both Codex counters
      reproduce there, and every missing right refuses.
    - **Station NAME: OPEN.** The `CreateWindowStationW` documentation reserves a named station to
      Administrators, so the named path needs native UNELEVATED qualification. Design response, NOT
      implemented:
      - a NULL name, so the system forms it from the logon session;
      - `CWF_CREATE_ONLY` kept, so an existing same-session station refuses: denial of service only, never an
        attach;
      - the assigned name witnessed through `UOI_NAME`;
      - `lpDesktop` bound into the plan after creation and before `CreateProcessAsUserW` (a two-phase plan
        check);
      - one mediated run per logon session at a time.
      Native rows: W12-station-named-unelevated, W12-station-unnamed-unelevated, W12-desktop-broker-mask.
    - **sha256.**

      | File | sha256 |
      |---|---|
      | `source_intelligence_windows_nt` | `c4c5c49bacff4685fd1c160a810cff7651c459436e08357827b000d0b7dd2996` |
      | `source_intelligence_windows` | `f0b680b598aee0749ae009f05c8bec54d117a2ceaf085820e756d09bb6ef72ed` |
      | NT tests | `81a95216…` |

    - **Tests.** The NT module gave 79 run, 1 skipped, OK, as an in-process check only. The FOCUSED SUITE RUN
      IS OWED: its detached launch was denied by the auto-mode classifier and was not retried.
    - **Union.** The re-pin stays deferred.
13. **The unnamed station and the exact offline dependency authority** (`9db479609`; UNQUALIFIED; nothing
    executed on Windows).
    - **Unnamed station (IMPLEMENTED-UNQUALIFIED).**
      - `create_private_desktop` passes a NULL station name, so the system forms it from the logon session.
      - It keeps `CWF_CREATE_ONLY`, so an existing same-session station refuses: denial of service only, never
        an attach.
      - A NAMED spec refuses before any call while `NAMED_STATION_QUALIFIED` is False.
      - The assigned name is read back by handle (`UOI_NAME`) and must be joinable.
      - **Two-phase plan.** Phase 1 requires `lpDesktop` to be unbound. Phase 2 binds it ONLY from the witnessed
        name, into a plan that differs in nothing else, before any job or child exists.
      - **One run per logon session.** `CWF_CREATE_ONLY` enforces this across processes, and an in-process
        guard refuses a second live desktop before any call.
      - The documented access masks are unchanged, and the fake enforces them. The fake also models the NULL-name
        assignment and the refusal of an existing station.
    - **Dependency authority (exact for what is derivable offline).** `DEPENDENCY_AUTHORITY` has these rows:

      | Row | Status | Basis |
      |---|---|---|
      | `system32-direct` | reviewed | the PE import tables of node.exe `b3094d0b` and the addon `45ece7c1` |
      | `api-sets` | OWED NATIVELY | the six names in `SYSTEM32_API_SET_IMPORTS` are listed, but never granted as a file; their host DLLs come from the target's schema |
      | `knowndlls` | reviewed | EXACT reviewed names only; the `\KnownDlls\*` wildcard is REMOVED |
      | `system32-transitive` | OWED NATIVELY | the system images are not available offline |
      | `ipc` | reviewed | the CSR `ApiPort` only; every other port is owed |

      `system32_authority_from_images` re-derives the direct and API-set sets, and the opt-in tgz test equals the
      constants. Every unlisted image, section or port stays a sticky refusal.
    - **Tests (in-process, `python -B`, no detached launch).** windows_nt: 86 run, OK, with the opt-in tgz test.
      windows_bundle and platforms: 105 run, 2 skipped, OK. The focused suite is still OWED.
    - **sha256.**

      | File | sha256 |
      |---|---|
      | `source_intelligence_windows_nt` | `1bc4e4b6c76dd01fab3b6d8c991e0c02b11fa5cfbc4bda1100240a0774a26d31` |
      | `source_intelligence_windows` | `3d1cacb811d284222ca0e12cdd13e78fd0cd7090de226e3ff4bd1b337cb38714` |
      | NT tests | `12f765f0…` |

    - **Native rows owed:** W12-station-unnamed-unelevated (the name format, the existing-station refusal, the
      child on the private desktop) and the W13 census for the API-set hosts, the transitive images, the
      KnownDlls list and IPC.
    - **Union.** The re-pin stays deferred.
14. **Codex source findings on item 13, repaired at `5ed82b959`** (UNQUALIFIED; in-process tests only).
    - **The phase-2 re-check was tautological.** `replace(bound, desktop=None)` always equalled the live plan, and
      the plan's token dict is mutable. The repair:
      - ONE central exact canonical check (`_canonical_reasons`) now runs in BOTH phases.
      - Phase 1 admits the plan with `lpDesktop` unbound and keeps a DEEP COPY of it.
      - Phase 2 runs after the witness and never creates a second station. It requires the live plan to still
        equal that copy. It then builds the launch plan FROM the copy, with `lpDesktop` set to the witnessed value,
        and re-runs the central check with `lpDesktop` required to equal it exactly.
      - Memory-only mutations made during `create_private_desktop` (the token default DACL, the restricting
        list, the token object SDDL, the flags, the process or thread SDDL, a pre-bound desktop) each refuse
        before any job or child.
      - The launch uses the deep copy, never the caller's dict.
    - **The per-session slot was not atomic.** It is now CLAIMED atomically under a lock BEFORE the first Win32
      call, and released on every failure path and at close (`PrivateDesktop.reservation`). A re-entrant run
      while one is in flight refuses before any call. `CWF_CREATE_ONLY` still guards across processes.
    - **Tests (in-process, `python -B`).** windows_nt: 90 run, OK. windows_bundle and platforms: 105 run, 2
      skipped, OK. The focused suite is still OWED.
    - **sha256** (updated to the item 15 bytes; item 14 itself was `0bee4628…` and NT tests `ce5d60eb…`).

      | File | sha256 |
      |---|---|
      | `source_intelligence_windows_nt` | `8f8c9b4deaeedde10640a5339c0792b6be8a76a298818b08581c34dac943f733` |
      | `source_intelligence_windows` | `8dd9aedda7c5b42cc16ab76f9032ce5982e6bc3776ebf5fc67de4737744ebc8b` |
      | NT tests | `9979e427939b85869d0fcbc02af7186985dfe8d03f4ca4aec14845b9a79878b6` |

    - **Union.** The re-pin stays deferred.
15. **Addendum: the per-open byte-range-lock Key** (design fixed here, then implemented in the mediator;
    UNQUALIFIED, MOCK only, NOT WIRED; production still refuses typed). Items 2 and 10 listed it as design only.
    - **Why the kernel `Key` alone is not enough.** These are premises, owed natively as W13-lock-semantics:
      - Every served open of an output is a duplicate of ONE held file object.
      - An NT byte-range lock is owned by (file object, process, `Key`). The Win32 lock calls pass `Key` 0.
        So in P, every open of the db is ONE owner, and an unlock through one open releases another open's lock.
      - Locks are dropped at cleanup, when the LAST handle to the file object closes. B's held handle keeps the
        object open, so P closing an open never drops that open's locks.
      - Only P's process can unlock P's locks, so B cannot release them for P.
      - Rewriting `Key` on its way to the kernel would therefore leave a closed open's locks held for the run.
    - **The semantics.**
      - **Owner.** Each served OUTPUT open (served by `_open_output`) gets its own lock `Key` when it is served.
        The keys come from one per-run counter, start at 1, and are NEVER reused, even after a close or when a
        handle value is reused. Input and directory opens get no key: each is a fresh file object, closed with
        P's handle, so the kernel lock semantics already hold per open.
      - **Mediation.** `NtLockFile` and `NtUnlockFile` become mediated stubs. On a live served output handle
        they are ANSWERED from B's lock table and never reach the kernel. The owner is the open's key, and the
        caller's `Key` argument is never honored: the reviewed caller (kernel32) passes 0. A non-zero caller
        `Key`, including another open's key, is a sticky refusal.
      - **Conflicts** (per output object, by file id). An exclusive request conflicts with any overlapping lock.
        A shared request conflicts only with an overlapping exclusive lock of ANOTHER owner. A conflict with
        `FailImmediately` is answered `STATUS_LOCK_NOT_GRANTED`. A conflict that would block is a sticky
        refusal, because a broker-side wait is unreviewed (SQLite always fails immediately).
      - **Unlock.** An unlock removes one lock of the SAME owner with the exact offset and length; an exclusive
        lock goes first. Anything else (an unlock without a lock, or another open's range) is
        `STATUS_RANGE_NOT_LOCKED`.
      - **Close.** NtClose of a served output open drops that open's locks (the per-open cleanup). So does every
        path that forgets a served entry: a census or use-time liveness failure, or a handle value served again.
        Locks on a retired object stay with their open until it closes.
      - **Refusals and denials.** On a delete-intent served handle (no read or write data access) the call is
        answered `STATUS_ACCESS_DENIED`. A zero length, an `Event` or an `ApcRoutine` is a sticky refusal
        (unreviewed). A range past 2^64 is answered `STATUS_INVALID_LOCK_RANGE`.
      - **Foreign handles.** A lock call on a handle that is not a live served entry is identified at the
        moment of the call. If it names a present or retired output object, it is a FOREIGN handle (for
        example P's own duplicate of a served handle) and a sticky refusal: its kernel lock would be invisible
        to the table. Any other handle continues to the kernel.
    - **Residual (stated, not claimed).** The emulated locks are ADVISORY. The kernel does not check
      `NtReadFile`/`NtWriteFile` against them. SQLite never reads or writes the db's lock-byte page and maps
      `-shm`, so the provider does not depend on mandatory enforcement; W13-lock-semantics must witness that.
      A lock issued by a direct `syscall` reaches the kernel with key 0. That is P's own self-confusion, not an
      authenticity gap: the held share-READ object still refuses every foreign write.
    - **Native qualification owed.** W13-lock-semantics, which now also requires a closed connection's locks
      to be released. The census of key-bearing calls (W13-census) must show only the reviewed kernel32 forms.

**Unmet (release-blocking; the platform batch adds implementation, not qualification):**

- root's review of the exact production source;
- Linux x86_64: the narrow Codex reviews are DONE (Q3b native audit, 146 checks; Q4b provenance and custody, 30
  checks; Q6, 78 checks), but the full current-union production review and qualification are still owed; the postlin currentness NATIVELY (Q5 CLOSED the consumer binding
  at COMPONENT scope only, DEV aarch64, through the dispatch consumer; Q6 CLOSED the next-operation consumer gap
  NARROWLY, natively on x86 on the same applied P8 database with a separate peer process (Codex, 78 checks); no
  qualification; never a refusal of legitimate post-commit edits); the full source-intelligence module
  natively on the Q4 lock-fix candidate; then the reviewed flag flip and the protected step journeys;
- the compensation lineage-lock defect: fixed on the C2 branch by cherry-picking core-16 `ab439129d`; the
  canonical strict census helper is still to be integrated with the final core union (no prefix waiver);
- Windows: the NT-debugger mediation serving the unmodified provider's by-path opens (repeated opens, the
  delete lifecycle, `codegraph.lock`) with an integrated CodeGraph positive and peer denial (2c; Q7 decision core
  and debug-loop protocol IMPLEMENTED-UNQUALIFIED, mock only; Win32 ports and wiring NOT IMPLEMENTED; W13 unrun);
  network confinement (2b; loopback delivered natively in Q3; Q7 mediation-layer refusal IMPLEMENTED-UNQUALIFIED
  and cooperative; kernel layer unknown pending W14, otherwise INFEASIBLE without a new principal or admin); a
  broker protected from birth (2d; INFEASIBLE on the reviewed launch path without elevation, a separate account or
  Microsoft PPL signing, which is unrelated to K0; Q7 protected
  relaunch is a partial mitigation, W15 unrun); the Q5 bundle custody's creating write handles block the image
  load (Q7 finding; repair design-only); input confinement (2a insufficient; candidate (c) DESIGN only, NOT WIRED; its W12 matrix
  unrun); the native bundle custody controls (by-path open of the held stage, creator WRITE_DAC, same-user
  WRITE_DAC negative; Q5 custody is UNQUALIFIED, model only); the native run of 2a and the corrected W10 harness
  (all blocked by `windows-11` MISALIGNED, cleanup needs user authorization) (all BLOCKED; the output-object
  component exists and W9 passes);
- macOS: directory creating custody (BLOCKED: C1 and C7 refuted, C6 on hold), output authenticity, the
  Darwin bundle binding and launcher (not implemented);
- scale and full-repository qualification;
- the published-1.3.1 and native full-release journeys;
- independent review of the union pass.

## Not claimed

The following are outside this ADR's claims:

- Native-input coverage, reuse, determinism, executable provenance, or anything ADR 0079 claims.
- Protection against root or `CAP_SYS_PTRACE` holders, kernel defects, or denial of service (a peer
  can still kill the provider).
- The owner process's memory before B forks.
- Provider self-confusion. For example, the provider writing into its own plumbing pipe is detected
  and refused, but it is not modelled as an attack.
- Performance at full scale. On the 7-file git fixture (P9), `init` took 6989 trace stops and 1209 ADDFDs
  in 2.6 s, `status` 1773 stops in 0.6 s and `sync` 2154 stops in 0.8 s. Scaling to real repositories is
  unmeasured.
- A full-graph or cross-platform claim. P9 is parity on two small fixtures only.

## Evidence

**HISTORICAL.** This section records the FIRST ARM DEV union pass: manifest `a07ccdf8…cd64`, 254 files,
`run_all.sh` rc 0 in 31.6 s, archived as `raw-archive/union3-a07ccdf8`. Its wording is that DEV harness's. The
current state is in the dated native batch sections (Q1–Q4) and the Q4 re-pin. Two rows have been overtaken:

- **P4 "never read":** in Q3b's native escape row, the peer's diagnostic observation happened AFTER the refusal.
  `accepted_output=None` records that nothing was accepted, NOT a zero-read instrumentation.
- **P8 postlin "detected by the currentness check":** that was the DEV harness's named-file digest. The native
  next-operation CONSUMER binding is OPEN (see Q4, item 4).

Proof bundle: `~/.local/share/fleet-migration/puck-volume/tmp/c2b-proofs/`. It holds the scripts, the raw
reports and `SHA256SUMS`.

- **The manifest at that pass (HISTORICAL)** had sha256 `a07ccdf8a4ef7cd7b08d0afc0ccdcb7d7127d53e0290cc3a03492e2cfd50cd64`
  and lists 254 files. Every raw report comes from ONE final union pass, `scripts/run_all.sh` with rc 0 in
  31.6 s (`raw/union-pass.log` `098e0f4f…`). P9's raw reports are produced by the repaired publication
  helper `p9_parity.py` `c74d2e1a…e813`, on which Codex's independent foreign-directory replay is CLOSED
  (`codex-c2-p9-foreign-canonical-directory-repair-replay.json`). That closure is for that proof-helper
  counter only.
- **The broker harness** `scripts/c2bbroker.py` is `da19f5b4…33bf`. It adds the directory namespace and the
  fd identity oracle. It **supersedes** `20fafe07…d919`, the harness Codex reviewed, so every P0–P10 result
  below needs Codex's review of this harness before it counts.
- **Earlier raw trees are archived, not deleted.** They are under `raw-archive/manifest-93a07324/`,
  `raw-archive/union1-42c8710d/` (a superseded first union pass before the publication fix) and
  `raw-archive/union2-c635336a/` (the pass whose P9 came from helper `53112aa9`, archived with that source).
  The raw tree of manifest `33d7faf3…` was overwritten by an earlier concurrent run and is not recoverable;
  that is disclosed here.
- **No positive here is production acceptance.**

| Proof | Result |
|---|---|
| P0 host facts | aarch64 7.0.0-1025-nvidia. Yama ptrace_scope 1, fs.suid_dumpable 2, vm.memfd_noexec 0, actions include user_notif and trace. |
| P1 binding | The derived case C argv and path equal the configured command's actual final execve. The environment delta is only `CODEGRAPH_HOST_PPID` and `PWD`. The configured command prints 1.6.2. |
| P2a path read | The provider is non-dumpable. As tracer, B is denied `process_vm_readv` and `/proc/P/{mem,maps,environ,fd}`, and still reads paths by register self-copy. The 0500 control is dumpable. |
| P2 sealed exec | The bundled node `v24.16.0` and `codegraph-kernel.node` run from sealed copies. In the control, every executable mapping is a sealed memfd or `[vdso]`. |
| P2b case C | `--version` prints 1.6.2, with the served `lib/` digest equal to P1's. `init /proj` now indexes the one-file fixture (1 file, 3 nodes, 3 edges). This is a smoke check; P9 is the parity evidence. |
| P3 authenticity | Control: the foreign write is accepted. Protected: every peer attempt on P and B is denied, and the accepted digest is the provider's own bytes. Signal: refused. |
| P4 shutdown | Tail: POLLHUP only after the last thread. Escape: no POLLHUP, refused, never read. Deadline: refused. |
| P5 FD authority | Metadata calls are refused on every class, import and network are refused, and the host fixture is unchanged. |
| P6 support | Simulated USER_NOTIF or ADDFD absence refuses typed before any stage. |
| P7 inherited fds | Host fds at 70000 and 499999, and an alias on slot 1003, give EBADF, and the fixture is unchanged. The `keep_fd=70000` control does change the fixture. Codex's repair replay closed `c2-high-fd-counter`. |
| P8 owner boundary | The owner uses the real core-15 `hold_witnessed_staging` and `create_witnessed_directory` and C2's `_write_held_file`, against a same-uid sibling peer. **control** (dumpable owner): the peer writes the stage and forges the digest through `/proc/O/fd`, and the owner ACCEPTS foreign bytes. **protected** (an exec-only sealed-loader re-exec, non-dumpable before any custody handle): every channel is denied, and the accepted bytes are authentic. **pathwrite** (the peer writes the stage by path): refused at linearization with `output_unauthentic`, and compensated. **postlin** (a write after linearization): not prevented, but detected by the currentness check. P8 runs with this session's own venv (`tmp/c2b-venv`, the pyproject dependencies). |
| P9 non-empty parity | The configured provider, case A on the host versus case C under the broker, runs `init`, `status`, an edit, `sync` and `status`. All exits are 0, the shutdown witness holds on every command, and nothing is sticky. **plain** fixture: 14 nodes and 17 edges, then 15 and 19. **git** fixture: a `.gitignore`'d `build/`, a tracked-but-ignored file, an untracked file and an ignored log. The broker's snapshot is the PRODUCTION C2 inventory (`_source_paths`, git-visible). Counts are 17 nodes and 22 edges, then 18 and 24. In both modes the node and edge SETS equal the host's, the status counts are equal, and integrity is ok. **Publication:** after `init` and after `sync`, the bytes are sealed by the PRODUCTION `_seal_bytes` into a held `hold_witnessed_staging` area. That stage stays held through publication. The bytes go into a `create_witnessed_directory` generation via `renameat2(RENAME_NOREPLACE)` relative to held descriptors, and are re-read through the held descriptor afterwards. The process is non-dumpable, every descriptor is CLOEXEC, and each later command starts from the PUBLISHED bytes. `PARITY` also requires the published sync generation's graph to equal the host graph. **Modeled boundary (explicit):** the `renameat2` stands in for C2's journaled no-replace publication, and that boundary is UNQUALIFIED: it is not the canonical owner and not a release waiver. The journal record, commit and compensation are not exercised by P9; P8 exercises the linearization and compensation. |
| P10 x86_64 tables | Syscall numbers come from libseccomp 2.5.5 (`SCMP_ARCH_X86_64`), and every name resolves. The legacy path calls are served, and x32 and foreign arches KILL. A 607-instruction F1 is checked by an exhaustive interpreter: 2373 rows, 0 mismatches. The LIVE aarch64 F1 matches the same model with 0 mismatches. **Compiled, NOT executed on x86_64.** |

## Unmet obligations

These are implementation and proof obligations, not open choices. **HISTORICAL list** (as of manifest
`a07ccdf8`). The CURRENT release-blocking list is the "Unmet" list after the Q4 batch section; items 1 and 4
below have since been partly overtaken by native execution, but none is closed by qualification.

1. **Codex review of the new harness** (`da19f5b4`), of `p9_parity.py` and `p10_x86_64_tables.py`, and of
   the P0–P10 outputs under manifest `a07ccdf8…cd64`. Until then none of them count.
2. **The canonical journaled publication.** P9 models it with `renameat2` (see Evidence); that boundary is
   UNQUALIFIED and is not a release waiver. The production owner must publish through C2's real canonical
   owners and journal, with this linearization re-read before the commit.
3. **A reviewed production owner** implementing §1–§13 (including the owner re-exec of §10), with its own
   counters.
4. **The platform positives.** None of these is a waiver; each is release-blocking:
   - x86_64 execution of P2–P9;
   - macOS and Windows: the §12 candidates must be proven against same-uid peer counters.
5. **Scale.** Real-repository runs, with directory-namespace budgets and timings.

## Open questions for review

Codex's review decision answered the original eight questions. These remain:

1. The fd identity oracle (§4): is the register-only `F_GET_SEALS`/`lseek` protocol and its sticky
   inconsistency rule acceptable as the directory-descriptor identity?
2. Should the production publication use O_TMPFILE plus `linkat` to remove the pre-publication path window
   (§10)? That changes the canonical form.
3. Which principal should macOS and Windows use for the output store: a dedicated-user helper, or an OS
   container protection (§12)?

## Consequences

- C2 stays on HOLD. Nothing here is production approval.
- The broker direction has non-empty, git-backed parity evidence on two small fixtures (HISTORICAL DEV pass)
  and native x86_64 cell evidence through Q4b (UNQUALIFIED).
- ADR 0079 is untouched.
- Production broker code exists: the Linux aarch64 owner, with x86_64 refused as UNQUALIFIED, and Windows and
  macOS refusing typed. None of it is accepted before root's review, and Q4's narrow acceptance of the contained
  check is not a qualification.

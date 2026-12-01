# ADR 0082: Closed provider broker for required source intelligence

- Status: Proposed. This is a design draft for independent review. It contains no production code, and
  the C2 HOLD is unchanged. Bounded proofs back it (see Evidence). Nothing here is acceptance, and nothing
  lifts the hold.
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

Proof bundle: `~/.local/share/fleet-migration/puck-volume/tmp/c2b-proofs/`. It holds the scripts, the raw
reports and `SHA256SUMS`.

- **The current manifest** has sha256 `c635336aac802341993ae04cfd2948a09af43af08e3305a3b9daae3e96c07001`
  and lists 193 files. The raw reports come from ONE frozen union pass, `scripts/run_all.sh` with rc 0 in
  34.5 s (`raw/union-pass.log`).
- **P9's publication helper was repaired after that pass**, for Codex's
  `codex-c2-p9-foreign-canonical-directory-counter`: it now refuses BEFORE any publication effect when the
  generation is not the witnessed node, when its parent is not the held canonical parent, or when custody or
  the digest differ.
  - The producer of the current P9 raw reports is archived byte-exact as
    `raw-archive/p9_parity-53112aa9-produced-current-p9-raw.py`.
  - The repaired helper is `c74d2e1a…e813`. Its positive path is unchanged and only refusal checks are
    added, so per Codex no provider ladder was rerun.
  - Codex's replay against the repaired helper (`codex-claude-review/c2-p9-foreign-replay-agent2/`)
    returns `refused` with `refused_before_effect=[generation_is_witnessed_node]`. The foreign directory
    received no database, and its data is preserved.
- **The broker harness** `scripts/c2bbroker.py` is `da19f5b4…33bf`. It adds the directory namespace and the
  fd identity oracle. It **supersedes** `20fafe07…d919`, the harness Codex reviewed, so every P0–P10 result
  below needs Codex's review of this harness before it counts.
- **Earlier raw trees are archived, not deleted.** They are under `raw-archive/manifest-93a07324/` and
  `raw-archive/union1-42c8710d/`, the latter being a superseded first union pass before the publication fix.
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
| P9 non-empty parity | The configured provider, case A on the host versus case C under the broker, runs `init`, `status`, an edit, `sync` and `status`. All exits are 0, the shutdown witness holds on every command, and nothing is sticky. **plain** fixture: 14 nodes and 17 edges, then 15 and 19. **git** fixture: a `.gitignore`'d `build/`, a tracked-but-ignored file, an untracked file and an ignored log. The broker's snapshot is the PRODUCTION C2 inventory (`_source_paths`, git-visible). Counts are 17 nodes and 22 edges, then 18 and 24. In both modes the node and edge SETS equal the host's, the status counts are equal, and integrity is ok. **Publication:** after `init` and after `sync`, the bytes are sealed by the PRODUCTION `_seal_bytes` into a held `hold_witnessed_staging` area. That stage stays held through publication. The bytes go into a `create_witnessed_directory` generation via `renameat2(RENAME_NOREPLACE)` relative to held descriptors, and are re-read through the held descriptor afterwards. The process is non-dumpable, every descriptor is CLOEXEC, and each later command starts from the PUBLISHED bytes. `PARITY` also requires the published sync generation's graph to equal the host graph. **Modeled boundary (explicit):** the `renameat2` stands in for C2's journaled no-replace publication, and that boundary is UNQUALIFIED. The journal record, commit and compensation are not exercised by P9; P8 exercises the linearization and compensation. |
| P10 x86_64 tables | Syscall numbers come from libseccomp 2.5.5 (`SCMP_ARCH_X86_64`), and every name resolves. The legacy path calls are served, and x32 and foreign arches KILL. A 607-instruction F1 is checked by an exhaustive interpreter: 2373 rows, 0 mismatches. The LIVE aarch64 F1 matches the same model with 0 mismatches. **Compiled, NOT executed on x86_64.** |

## Unmet obligations

These are implementation and proof obligations, not open choices.

1. **Codex review of the new harness** (`da19f5b4`), of `p9_parity.py` and `p10_x86_64_tables.py`, and of
   the P0–P10 outputs under manifest `a882c76d…3047`. Until then none of them count.
2. **The canonical journaled publication in P9.** P9 models it with `renameat2` (see Evidence). The
   production owner must publish through C2's journal, with this linearization re-read before the commit.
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
- The broker direction now has non-empty, git-backed parity evidence on two small fixtures. That evidence is
  pending Codex review of the new harness.
- ADR 0079 is untouched.
- No production broker code exists until review.

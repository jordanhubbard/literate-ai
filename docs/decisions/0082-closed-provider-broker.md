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

The broker process B is forked from the owner with the owner's dumpable flag cleared just before the
fork. B is therefore **non-dumpable from birth**: the mm flags are copied at fork, so a peer handle
opened earlier on the owner never reaches B's mm. The owner restores its own flag after the fork.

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
| Kernel-allowed (no path, anonymous objects only) | read/write and their p/v forms, lseek, close, close_range, dup, dup3, fstat, fstatfs, fsync, fdatasync, ftruncate, mmap, munmap, mremap, mprotect (JIT, §7), madvise, brk, futex, set_robust_list, rseq, set_tid_address, the id queries, capget, sched_get*, sched_yield, uname, getrandom, clocks and sleeps, signal masks and handlers, exit, exit_group, epoll*, eventfd2, pipe2, getdents64, ppoll, pselect6, membarrier, sysinfo, getrusage, umask, set/getsockopt, shutdown, wait4, waitid | `ALLOW` |
| Register-checked | `clone` only with exactly the glibc thread flags `0x3d0f00` (else EPERM); `ioctl` TCGETS, FIONBIO, FIOCLEX, FIONCLEX only (else ENOTTY); `fcntl` DUPFD, GETFD, SETFD, GETFL, SETFL, GETLK, SETLK, SETLKW, DUPFD_CLOEXEC, GET_SEALS only (else EINVAL); `prctl` SET_NAME, GET_NAME, GET_DUMPABLE, SET_VMA only; `socketpair` AF_UNIX only; `prlimit64` pid 0 only | ALLOW or ERRNO |
| Refused EPERM | fchmod(at), fchown(at), all xattr forms, utimensat (including futimens), fallocate, flock, socket, bind, listen, accept, connect, sendto, recvfrom, sendmmsg, recvmmsg, ptrace, process_vm_*, kcmp, pidfd_open, pidfd_getfd, pidfd_send_signal, kill, memfd_create, memfd_secret, userfaultfd, open_by_handle_at, name_to_handle_at, setns, unshare, mount family, chroot, pivot_root, symlinkat, linkat, mknodat, statfs, fchdir | ERRNO |
| Refused ENOSYS | clone3 (glibc falls back to the checked clone), io_uring_* (libuv falls back), openat2 | ERRNO |
| Tracer-checked | tgkill, tkill: target in the provider's own thread group only | TRACE |
| NULL-path forms | newfstatat and statx with `args[1] == NULL` (fd-only, kernel ≥ 6.11): no path exists | ALLOW |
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
- **`dirfd` other than `AT_FDCWD`.** These are resolved through an **fd identity oracle**:
  1. an injected `fstat(dirfd, buf)` into the provider's own buffer;
  2. a copy-out of its `st_ino`;
  3. a match against B's served directory proxies.

  This is designed but **not yet proven** (open question 2).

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
- **Directories** are answered from bound facts: stat and access are served now. Directory handles
  (`O_DIRECTORY`) and `getdents64` listings come through anonymous proxy objects and the fd identity
  oracle. **Not yet built:** `init` currently indexes no files (open question 2).
- **Synthetic answers** come only from a reviewed table, for example `/proc/self/exe` → `/cg/node`.
  Unbound kernel views are answered `ENOENT`, never continued:
  - `/proc/self/{maps,cgroup}`, `/proc/{meminfo,stat,version_signature}`;
  - `/sys/devices/system/cpu/online`, `/dev/null`, `/etc/ssl/openssl.cnf`, `/etc/ld.so.preload`.

  node, `codegraph --version` and `codegraph init` tolerate this.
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

### 10. Canonical stage: publication

Copy-out and sealing run **inside B**, after §8:

1. read `codegraph.db` (with `-wal` required empty or absent) from its memfd into B's memory;
2. run C2's in-memory `_seal_held` (deserialize, backup, integrity_check, serialize, WAL to legacy
   header);
3. compute the acceptance digest;
4. write the sealed bytes into the core-15 exclusively created **held** file descriptor. B inherits
   that descriptor; it lives inside the `hold_witnessed_staging` stage, whose parent chain was created
   by `create_witnessed_directory`.

The owner then:

- verifies the staged bytes against B's digest through the held descriptor;
- publishes only through the existing journaled no-replace publication bound to the recorded parent
  nodes.

`_make_held_directory`, the shadow and scratch directories, `_ISOLATION_WRAPPER`, `_isolation_preexec`
and the user and mount namespace are **retired**: the broker needs no host scratch.

The owner's own memory is the trust anchor of every custody claim in this framework, including journals
and witnesses, so B returns only a digest and a status to it, never authority (open question 3).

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

- **Linux aarch64** is the only proven platform.
- **Linux x86_64** needs its own reviewed tables (syscall numbers, register conventions, `fork`/`vfork`
  and the arch check). It is not done.
- **macOS and Windows** have no designed or proven equivalent. Their positive requirement for the
  required provider **remains**, and today they can only refuse with a typed refusal. That is a
  release blocker for those platforms, not a waiver.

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
- Performance at full scale. On the empty fixture `init` took 6130 trace stops in 1.9 s; directory
  emulation is unmeasured.

## Evidence

Proof bundle: `~/.local/share/fleet-migration/puck-volume/tmp/c2b-proofs/`. It holds the scripts, the
raw reports and `SHA256SUMS`. The manifest's sha256 is `33d7faf3171048cc4934dee39c0815e487b173cfd61cb8fe1a64a4553bd139b1`
(52 files). The broker harness `scripts/c2bbroker.py` is `20fafe07…d919`. All proofs are PROOF ONLY and are reproduced by `scripts/run_all.sh` in
13.2 s. The harness `c2bbroker.py` is not the production owner.

| Proof | Result |
|---|---|
| P0 host facts | aarch64 7.0.0-1025-nvidia. Yama ptrace_scope 1, fs.suid_dumpable 2, vm.memfd_noexec 0, actions include user_notif and trace. LSMs: lockdown, capability, landlock, yama, bpf, ima, evm. |
| P1 binding | The derived case C argv and path equal the configured command's actual final execve. The C2 environment keys are equal; the additions are only `CODEGRAPH_HOST_PPID` and `PWD`. The configured command prints 1.6.2. The chain and closure digests are recorded. |
| P2a path read | Provider non-dumpable (`PR_GET_DUMPABLE`=2). B, as tracer and parent, is denied `process_vm_readv` (EPERM) and `/proc/P/{mem,maps,environ,fd}` (EACCES). B still reads a page-straddling key, answers EFAULT for an unmapped pointer, and serves fd, stat, NULL-path and readlink answers. The 0500 control shows dumpable=1 and B's access OK. |
| P2 sealed exec | The bundled node runs from sealed copies: `v24.16.0`. It dlopens the sealed `codegraph-kernel.node` (5 exports). In the control, every executable mapping is a sealed memfd or `[vdso]`. |
| P2b actual case C | `codegraph.js --version` prints `1.6.2`, with the served `lib/` tree digest equal to P1's. `init /proj` exits 0 and prints "No files found to index", because directory opens are refused. That is a **zero-work diagnostic, NOT compatibility evidence** and not a positive (see Unmet obligations). |
| P3 authenticity | Control: the foreign write is accepted. Protected: 300 of 300 peer attempts are denied and the accepted digest is the provider's own bytes. Signal: refused. |
| P4 shutdown | Tail: POLLHUP only after the last thread; the read includes `TAIL-END`. Escape: no POLLHUP, refused, never read. Deadline: refused. |
| P5 FD authority | Every metadata call is refused on input, output and stdio. Output write, truncate, POSIX lock and shared mmap are allowed. Import, network and process calls are refused. Host paths are never continued. The fixture is unchanged. |
| P7 inherited fds | Host fds at 70000 and 499999 (`RLIMIT_NOFILE-1`) give EBADF in the provider, and the fixture is unchanged. **Alias:** sources pre-placed on other fixed slots plus a host fd on fixed slot 1003 still deliver the right objects, and the host fd is dropped. **Positive control:** with the test-only `control_keep_fd=70000`, the same write changes the fixture. This answers Codex's `c2-high-fd-counter`. |
| P6 support | Host supported. Simulated USER_NOTIF or ADDFD absence refuses typed before any stage. |

## Unmet obligations

These are implementation and proof obligations, not open choices. Until each is met, no compatibility
or positive claim exists for the real provider under this broker.

1. **The directory namespace.** How the provider enumerates source directories through the broker:
   - served directory handles with no host object;
   - directory fd identity (the oracle in §4) for `openat` and `getdents64` relative to a directory;
   - emulated listings bound to the sealed source snapshot, with cursor semantics shared by duplicates.

   Proven today: stat and access of directories only. Every directory open is refused, which is why the
   P2b `init` found no files.
2. **A real, non-empty graph's correctness.** The case C provider under the broker must do `init` on a
   non-empty source fixture, then `status`, an edit and `sync`, then `status`. The node and edge counts
   must equal a host-path run of the same fixture, `PRAGMA integrity_check` must be ok, and the run must
   finish with the shutdown witness, `_seal_held` and canonical-stage publication. A zero-work `init`
   (P2b) is NOT compatibility acceptance. The audit's earlier non-empty runs (10/10, then 11/12) used the
   insecure continuing probe and do not count.
3. A reviewed production owner implementing §1–§13, including the x86_64 tables, with its own
   counters.

## Open questions for review

1. Is the hybrid design acceptable as the only non-dumpable-compatible path reader? It combines
   ptrace (`RET_TRACE`) register self-copy with a cookie re-route to USER_NOTIF for ADDFD.
2. Directory handles, `getdents64` and the fd identity oracle are designed and unproven. They are
   required for a real `init` that indexes sources, and for its performance at scale.
3. Owner boundary. B runs `_seal_held` and writes the held descriptor, and the owner verifies the
   digest. Is that sufficient, given that the owner process is dumpable and Yama-dependent for peer
   memory writes? Or must the whole update owner run non-dumpable?
4. Are `ENOENT` answers for unbound kernel views acceptable, versus reviewed synthetic answers?
5. Should a `fs.suid_dumpable=1` host refuse, as proposed?
6. Is case A as identity-only (never run) acceptable as binding the configured provider?
7. macOS, Windows and Linux x86_64 positive designs.
8. Signals: should any foreign signal refuse the run, as proposed?

## Consequences

- C2 stays on HOLD until three things exist: a reviewed owner implementing this contract, the
  directory-handle proof, and a real positive `init` and `sync` with sources and publication through
  the canonical stage.
- ADR 0079 is untouched.
- No production broker code exists until review.

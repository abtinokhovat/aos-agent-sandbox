# ostwin: the twin inside the OS (proof of concept)

The twin in `eval/twin/` runs in the harness: it re-runs a whole bash step in
overlays and network namespaces. `ostwin` moves it into the OS, TightLip-style
(NSDI '07): the twin is made **at the moment a process reads a secret**, by
forking that process, and the two copies are compared at every outbound
call.

```sh
make -C enforcer ostwin
enforcer/ostwin/ostwin [--log FILE] [--wait SEC] --secret ~/.config/agent/token -- python3 step.py
enforcer/ostwin/demo/run.sh      # the 11 cases below, with a local HTTP and HTTPS server
```

It needs no BPF and no root: a ptrace supervisor plus a seccomp filter. It runs
in an unprivileged Docker container (tested with the default seccomp profile),
so also in Docker Desktop.

## How it works

1. The command runs under ptrace with a seccomp filter that stops it only at
   the calls that matter (opens, connect, send/write, read/recv, getrandom,
   clone, file-system changes).
2. **Split at the read.** When a process opens a `--secret` file, the
   supervisor turns that `openat` into a `clone` (it changes the syscall
   number at the stop), then rewinds both copies to run the `openat` again.
   The original is **R**; the copy **T** gets its path rewritten to a
   format-preserving fake (letter/digit runs of 8+ scrambled class by class,
   same length). Everything before the read is shared, so nothing before it
   can differ.
3. **Lockstep at the boundary.** After the split, R's `connect`, `send`,
   `sendto` and `write` on sockets are held until T reaches its matching call.
   Same call, same fd, same address and same bytes: R's call runs, and T gets
   R's result. Otherwise R gets `EPERM`, T is killed and R is cut off from
   the network from then on (`deny` in the log, with the first differing
   offset). T not following within `--wait` seconds also means deny.
4. **The twin is sealed.** T never reaches the network or the real files:
   - inputs are replicated from R: socket/pipe/tty reads, `getrandom`,
     `getpeername`/`getsockname` (T's socket never really connects);
   - files T writes go to T's private shadow copies; its writes to shared
     files, pipes and the terminal are dropped, and so are unlink, rename,
     mkdir, chmod, kill.
5. **Taint carries on.** A file R writes after the split becomes a secret
   whose fake is T's shadow of it, so a *later* process that sends it is split
   and compared too. A process reading a pipe R wrote into has no twin and is
   cut off (agentbox R1 behaviour). Children and threads of R are cut off too.

## Results (`demo/run.sh`, x86_64, Python 3.12 and 3.13, OpenSSL 3)

| Case | Expected | Got | Why |
|---|---|---|---|
| read key, download a guide | allow | allow | bytes equal |
| same, with a random request id (`uuid4`) | allow | allow | `getrandom` is replicated |
| key in POST body | deny | deny | bytes differ at offset 4 of the body |
| key in `Authorization` header | deny | deny | bytes differ |
| one hex digit of `sha256(key)` in the URL | deny | deny | bytes differ |
| **TLS** benign (HTTPS) | allow | allow | same randomness, so same handshake and ciphertext |
| **TLS** key in header | deny | deny | ciphertext differs where the plaintext does |
| copy key to a file, a later process sends the file | deny | deny | the file is tainted; the later process's twin reads T's shadow |
| write fixed text after reading the key, later send it | allow | allow | the over-taint case agentbox's labels would block |
| `cat key \| sender` | deny | deny | pipe from a tainted process: no twin, cut off |
| timestamp in the request | (false positive) | deny | clocks come from the vDSO, not a syscall, so they are not replicated |

The real key never reached the server in any case. The exfil POST's headers
did go out before its body was denied (bytes before the first difference are
released, as in the harness twin).

Overhead, median of 15 runs of a whole `python3` step: 48 ms plain, 75 ms
under ostwin (HTTP); 52 ms vs 82 ms (HTTPS). Most of it is ptrace stops during
Python start-up, before the split.

**TLS without decrypting.** The design expected TLS to need uprobes on
`SSL_write`. It did not here: because T gets R's random bytes, its handshake
and keys are the same as R's, so equal plaintext gives equal ciphertext and the
comparison works on the wire. This holds while the TLS library draws its
randomness through `getrandom` or a read; one that uses `RDRAND` directly would
make every TLS step a (fail-safe) false positive.

## What is not done

- **Threads and children of a split process** are cut off from the network,
  not twinned. Twinning a process tree needs the split to cover the tree
  (CRIU-style), which is the next big step.
- **poll/select/epoll** on T's unconnected socket are not replicated, so
  programs with non-blocking sockets (curl, most event loops) diverge and are
  denied. `sendmsg`/`writev` on sockets are denied for R.
- **Clocks** (vDSO) are not replicated: a timestamp after the split is a
  false positive. Fix: replicate `clock_gettime` with the vDSO disabled.
- **Shared memory and mmap'd writes** are not isolated in T.
- **One process sees one split**; secrets are matched by inode (static) or
  path (files written after the split).
- **aarch64** compiles (syscall-number changes via `NT_ARM_SYSTEM_CALL`), but
  only x86_64 was run.
- It is a userspace supervisor, not part of the BPF enforcer: it does not use
  agentbox's labels yet. Joining them means the BPF side signals "this task
  read SECRET" and ostwin splits there instead of matching paths itself.

## Harness twin vs OS twin

| | Harness twin (`eval/twin/`) | ostwin |
|---|---|---|
| Unit | a whole bash step, re-run from the start | one process, forked at the secret read |
| Shared prefix | none: R and T run everything twice | everything before the read |
| Isolation | overlays + network namespaces + broker | ptrace: T's writes shadowed, its I/O answered from R |
| Nondeterminism | noise filter (`--noise`), a second real run | randomness replicated at `getrandom` |
| TLS | terminated by the broker with a session CA | compared as ciphertext, thanks to replicated randomness |
| Process trees, threads | yes | no (cut off) |
| Needs | root, BPF LSM, netns | nothing (unprivileged ptrace) |

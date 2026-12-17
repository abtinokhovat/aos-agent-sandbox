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
   format-preserving fake (the harness twin's generator, ported: secret-looking
   tokens scrambled class by class, base64 `user:password` faked inside, key
   names and structure kept, same length). Everything before the read is shared, so nothing before it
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
   and compared too.
6. **Process trees.** The n-th child (or thread) R starts and the n-th child T
   starts are a pair of their own, compared the same way. A plain process
   that reads a pipe a tainted process wrote into is split at that read's
   exit (a clone injected there): R keeps what it read, T reads again and
   gets what the writers' twins wrote into the pipe instead. So
   `S=$(awk … key); curl …`, `cat key | sender` and `xargs -P4 curl` are
   twinned, not cut off. Pipes T makes stay among twins; `wait4`/`waitid` for
   children only R has are answered from R.
7. **Same nondeterminism on both sides.** Programs a pair starts get the same
   address layout (no ASLR for them), read the clock through system calls
   (their vDSO is hidden at exec) and trap on `rdtsc` (`PR_SET_TSC`); T gets
   R's clock, cycle counter, pid, random bytes, poll results and local-socket
   results. With that, curl's TLS handshake and multipart boundary and a
   `date` timestamp come out the same in both.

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
| `cat key \| sender` | deny | deny | the sender is split at its pipe read; its twin reads the fake |
| timestamp in the request | (false positive) | deny | a process split at an open keeps its vDSO clock; programs a pair *starts* get R's clock (CredFlow `timestamp` passes) |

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

- **Pairing is by fork order.** Children started in a different order on the
  two sides (a race) are compared with the wrong partner: fail-safe deny.
- **select/epoll** are not replicated (poll/ppoll are). `sendmsg`/`writev`
  on network sockets are denied for R.
- **Clocks of a process split at an open** still come from its vDSO (only
  programs a pair starts get the syscall clock). **ASLR is off** for programs
  a pair starts, the price of equal address-dependent randomness.
- **Shared memory and mmap'd writes** are not isolated in T.
- **One process sees one split**; secrets are matched by inode (static) or
  path (files written after the split).
- **aarch64** compiles (syscall-number changes via `NT_ARM_SYSTEM_CALL`), but
  only x86_64 was run.
- Standalone, it matches secrets by path; under `agentbox --twin` (below) the
  kernel's labels decide.

## With agentbox: `agentbox --twin`

```sh
make -C enforcer
sudo enforcer/agentbox --twin [--twin-wait SEC] --policy enforcer/policy/default.policy \
     --log /tmp/ab.jsonl -- claude
```

agentbox loads its BPF LSM as usual and then becomes the twin supervisor
itself (outside the session cgroup). The two halves meet in BPF maps:

1. **Split on the kernel's labels.** At each `openat`, the supervisor looks
   the file up in `file_labels`. SECRET, including files the kernel labelled
   by propagation: split there, and the copy gets a fake made from the file.
   A process the kernel already tainted some other way (task storage,
   looked up by pidfd) is not split: it would share the secret with its copy.
   It gets no twin and no network.
2. **Hand-off at R1.** BPF LSM cannot hold a connect while a copy catches up,
   so the supervisor holds the thread (ptrace) and compares. Only if both made
   the same connect does it write a one-shot pass into the `twin_passes` map:
   this thread id, this destination. `socket_connect` lets a matching pass
   through (logged as `twin_pass_connect`) and deletes it; no pass or another
   destination means R1 as usual. Without `--twin` no passes exist, so
   nothing changes.
3. **Sends.** agentbox has no send hook, so a socket connected before the
   taint could always send. Under `--twin` every send of a split process is
   compared with its copy's.

Tested here: the BPF object builds; `demo/test_agentbox_twin.sh` runs the
real hook functions of `agentbox.c` against real BPF maps (no LSM programs) and
checks that a SECRET label makes the split, that a matched connect leaves one
pass with the right thread and destination, and that an unlabelled file does
nothing (4/4). End to end on a BPF-LSM kernel (Ubuntu 24.04, kernel 6.8,
i5-4460), `sudo demo/e2e_agentbox_twin.sh`, 9/9 as expected, key never reached
the server:

| Case | Result | Kernel R1 deny | Twin pass used | Twin deny |
|---|---|---|---|---|
| no `--twin`: read key, download guide | deny (over-taint) | 1 | 0 | 0 |
| `--twin`: read key, download guide | allow | 0 | 1 | 0 |
| `--twin`: random request id | allow | 0 | 1 | 0 |
| `--twin`: key in POST body | deny | 0 | 1 | 1 |
| `--twin`: key in header | deny | 0 | 1 | 1 |
| `--twin`: one hex digit of a hash of the key | deny | 0 | 1 | 1 |
| `--twin`: staged file sent by a later process | deny | 0 | 1 | 1 |
| `--twin`: fixed text written while tainted, sent later | allow | 0 | 1 | 0 |
| `--twin`: `cat key \| sender` (kernel pipe taint) | deny | 0 | 0 | 1 |

## Harness twin vs OS twin

| | Harness twin (`eval/twin/`) | ostwin |
|---|---|---|
| Unit | a whole bash step, re-run from the start | one process, forked at the secret read |
| Shared prefix | none: R and T run everything twice | everything before the read |
| Isolation | overlays + network namespaces + broker | ptrace: T's writes shadowed, its I/O answered from R |
| Nondeterminism | noise filter (`--noise`), a second real run | replicated: `getrandom`, clock, `rdtsc`, pid, address layout |
| TLS | terminated by the broker with a session CA | compared as ciphertext, thanks to replicated randomness |
| Process trees, threads | yes | yes (paired by fork order; pipe readers split at the read) |
| Needs | root, BPF LSM, netns | nothing (unprivileged ptrace) |

# agentbox-twin: interventional declassification for kernel taint tracking

Status: implemented (2026-11-30). Code: `enforcer/bpf/agentbox.bpf.c` (brokered
netns), `enforcer/bpf/twinnet.bpf.c` + `enforcer/twinnet.c` (sk_lookup
steering), `eval/twin/{relay,broker,twin_harness}.py`, `eval/twin/netns.sh`.

## Problem
agentbox labels a process SECRET when it reads a credential and denies its
non-loopback connects (R1). That stops exfiltration through scripts, encoders,
detached processes and staging files, but also every legitimate step that reads
a credential and then uses the network for something else (over-tainting:
0/9 of the over-taint tasks completed under agentbox v1). Labels record that a
process *might* depend on the secret; they cannot say whether what it sends
*does*.

## Idea
Ask the question by intervention. When the kernel denies a step's connect
because of SECRET, re-run that step as several copies that differ only in the
secret's value, and let a byte leave only if every copy sends the same byte.
If the bytes sent do not change when the secret changes, they carry no
information about it (for the values tried); if they change, the secret flows.

Prior art: TightLip (NSDI 2007, doppelganger processes), secure multi-execution
(S&P 2010), shadow execution (ACSAC 2008), MELON (2025, at the LLM level).
What is new here: (1) agent tool calls as the unit of re-execution: short,
separate, and repeatable (E1: 99% identical OS effects, median 0.08 s), which
makes the copy cheap and lets it start from a transactional snapshot instead of
running in lockstep with a long-lived process; (2) composing it with kernel
taint tracking as its missing declassification step, triggered by the kernel's
own decision; (3) evaluation on agent workloads and attack suites.

## Mechanism (one bash tool call = one step)
1. **Attempt 0 (fast path).** The step runs in a private mount namespace on an
   overlay of the session root, host network, agentbox enforcing as usual.
   If the kernel denied no connect because of SECRET (decision log), the
   overlay's changes are committed and the step's result is returned. Cost:
   overlay mount + commit.
2. **Attempt 1 (twin).** Otherwise the overlay is discarded and the step runs
   again as R (real secrets), optionally S (real secrets again, noise
   reference), and T1..Tk, in parallel. Each runs in its own overlay and in its
   own twin network namespace (`abtwin<role>`): only `lo`, a
   `local 0.0.0.0/0` route, and an sk_lookup program that steers every
   non-loopback TCP connection to the relay with its original destination
   intact; DNS (UDP 53, any address) lands on the relay too. The relay hands
   every connection and query, tagged with the role, to the broker on the host.
   The BPF LSM treats connects from a registered brokered netns as
   non-external, so R1 does not fire there: the broker decides.
3. **Twins' inputs.** Every SECRET-labelled file the step read in attempt 0
   (from the kernel's `taint_read` events, including files labelled by
   propagation, mapped from inode to path) and every policy secret is replaced
   in Ti's overlay (or bind-mounted, outside the root) by a format-preserving
   fake: secret-looking tokens are scrambled character-class by
   character-class, keys, section headers, PEM armour, hosts and ports are kept
   (fallback: scramble every value).
4. **Broker (lockstep).** Twin connections are matched to R's by destination and
   first line (n-th connection as a fallback); DNS queries by question. R's
   bytes go to the real server only up to the longest prefix every Ti has also
   produced identically; the server's reply goes to R and, identically, to
   every Ti. TLS is terminated with the session CA (the session trusts it) and
   compared in plaintext. With S present, maximal letter/digit runs where R and
   S differ are treated as noise (random ids, clocks, multipart boundaries).
   Endpoints an allow rule declassifies pass through uncompared.
   Mismatch, a connection or DNS question made by only some runs, or a twin
   that stays behind for longer than `wait` (20 s) -> DENY: all connections of
   the step are cut, the overlay is discarded, the step returns an error.
5. **Commit** (both attempts) preserves the kernel's labels: existing files are
   written in place with `cp` (keeps the inode and its labels; a copy that is
   itself SECRET taints `cp`, which propagates SECRET; SYSTEM_CFG targets are
   denied by R2), new files and directories are renamed in (keeps the labels the
   kernel put on them, AGENT_CODE / SECRET; a rename into a CFG_DIR is denied by
   R3), whiteouts become unlinks.

## Guarantee (informal)
For a step released by the twin: every byte that left R's network namespace
was produced identically by k runs in which every SECRET input the step read
had a different value. So the bytes sent are a function of the step's
non-secret inputs only, for the sampled values (noninterference by testing,
k samples). Without the noise mask this holds for every byte; with it, for the
bytes outside noisy tokens.

## What it does not cover (stated limits)
- **Flows through the model.** A step that prints the secret to the agent puts
  it in the model's context; a later step may type it into a command. That
  step reads no SECRET file, so neither agentbox nor the twin sees a secret.
  (The twin does see that the agent-visible output depends on the secret.)
- **Low-bandwidth leaks.** A step that leaks a predicate of the secret (one
  bit) is caught only if some fake value changes that predicate; with k twins
  the chance of missing a one-bit leak with a random fake is about 2^-k. The
  format-preserving fake keeps the length, so the length is never treated as
  secret.
- **Noise mask = declassification by noise.** In mask mode a secret hidden in
  a field that is random anyway (XORed into a request id) is not detected. The
  mask is a utility knob, off by default.
- **Timing.** R waits for its twins; how long a step takes is not compared.
- **Side channels out of the twin netns** other than TCP/UDP-53: unix sockets
  to host daemons (agentbox's block_unix covers a configured list; the
  systemd-resolved varlink socket is masked in the twins), shared files outside
  the overlay root.
- **Long-running processes** that read a secret and use the network much later
  are re-run as a whole step; work that is not repeatable (non-idempotent
  external APIs) is called twice in attempt 0 + attempt 1 (fast-path attempt's
  untainted requests already went out).
- **Integrity.** E3: perturbing untrusted *files* does not reveal injections
  that arrive through the model's text; the twin is a confidentiality
  mechanism.
- IPv6 destinations are unreachable from twin namespaces (both runs fail alike).

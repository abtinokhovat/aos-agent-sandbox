# Notes

## Status
- [ ] Phase 0: environment check (must run on the Ubuntu box)
- [ ] Phase 1: install
- [ ] Phase 2: data
- [ ] Phase 3: replay harness
- [ ] Phase 4: measurement
- [ ] Phase 5: export

## Decisions / problems
- Repo scaffolded from macOS dev machine; all measurements run on the Ubuntu machine.

## Phase 0 (2026-10-16, home_local)
- Ubuntu 24.04.2, kernel 6.8.0-60, i5-4460 4c, 15 GiB, 413 GB free, cgroup v2, KVM present. See env/machine_info.txt, env/mitigations.txt.
- Docker 28.0.2 preinstalled (runc only). runsc and Go missing.
- **BLOCKER: DNS broken.** IP works (ping 8.8.8.8 ok), but resolver upstreams (178.22.122.100, 185.51.200.2 global; 192.168.31.1 on wifi) return "server misbehaving". GitHub/HF/PyPI/Docker Hub unresolvable. Waiting on user decision: mirror/proxy/DNS change.

## Phase 0/1 update (2026-10-16)
- DNS fixed: removed global DNS= servers and set DNSSEC=no in /etc/systemd/resolved.conf (backup .bak on VM). GitHub/HF/PyPI/Docker Hub now reachable from VM.
- storage.googleapis.com is 403 from the VM; official gVisor tarball (release-20261005.0) fetched on the Mac and scp'd. runc + runsc both run hello-world.
- Docker preinstalled is docker-ce+containerd.io; do not apt install docker.io (conflicts).

## Phase 2 (2026-10-16)
- Agents (all Claude Sonnet family, different scaffolds): mini-swe-agent v1.13.3 (bash-only, sonnet-4-5 label, model claude-sonnet-4-20250514 in sample), OpenHands (20250524, claude-4-sonnet), SWE-agent (20250522, claude-4-sonnet).
- Trajectories are NOT in git; they live in public S3: https://swe-bench-submissions.s3.amazonaws.com/{bash-only|verified}/<submission>/trajs/ (listing + GET work from the VM).
- All 500 Verified tasks attempted by all three. 40 selected with seed 20261016 (data/selection.json via scripts/select_tasks.py).
- Images: swebench/sweb.eval.x86_64.<owner>_1776_<repo>-<n>; ~55 GB compressed for the 40 (scripts/image_sizes.py). sympy-22914 size lookup failed transiently.
- Path differences to remap in replay: mini=/testbed, OpenHands=/workspace/<repo>__<ver>, SWE-agent=TBD.

## Phase 3/4 pilot (django__django-11099, 1 rep, both runtimes, 3 agents) 2026-10-16
- Harness: harness/parsers.py (trajectory -> steps.jsonl), harness/replay (Go: container lifecycle + per-step cgroup metrics),
  harness/replay/editor.py (in-container str_replace_editor replacement), harness/categorize.py, scripts/run_matrix.py, scripts/export_csv.py.
- Each step = one `docker exec ... bash -c`. cwd carried between steps only for OpenHands/SWE-agent (persistent shells); mini-swe-agent runs each command fresh.
  Shell `export`s do not persist across steps (known limitation).
- conda `testbed` env: captured once from a login shell and passed via `-e` (a per-step `bash -lc` cost ~110 ms CPU, swamping small steps).
- Env set to match originals: PAGER=cat MANPAGER=cat LESS=-R PIP_PROGRESS_BAR=off TQDM_DISABLE=1; UTF-8 locale ON for openhands/sweagent, OFF for mini
  (original mini run had no UTF-8 locale: a script printing non-ASCII exited 1; verified exit-code match only with locale off).
- Fidelity: fidelity_ok = replay exit code == original exit code (known for mini and OpenHands shell steps only; SWE-agent records none -> blank).
  Output hash match kept separately (out_match): differs legitimately when the original output was truncated by the scaffold or depends on CPU count
  (e.g. Django runtests "up to 8 processes" vs 4).
- Metrics notes: memory.peak is cumulative since container start (kernel 6.8 cannot reset it per step). io.stat read bytes are ~0 (page cache);
  under gVisor io.stat reflects gofer/host I/O. Processes spawned = PID delta of a subshell before/after the step (-1 for the marker);
  /proc/loadavg last-pid is empty under gVisor so it was not used.
- docker cp does not reach a gVisor sandbox rootfs; files are installed via `docker exec -i ... cat >`.
- Pilot timing (steps): mini runc 5.9s / runsc 8.9s; openhands 8.2 / 20.8; sweagent 11.5 / 26.5.
- TODO: syscall counting pass (runc: bpftrace by cgroup; runsc: strace via runtimeArgs or runsc metrics), then full 40-task run.

## Syscall tracing (2026-10-16)
- Separate pass (scripts/trace_pass.py) so tracing never perturbs timing; counts attached to all reps of (task, agent, runtime) at export.
- Step delimiting: replay -trace-marks creates /tmp/.aos_mark_s_N / _e_N inside the container.
- runc: bpftrace raw_syscalls:sys_enter scoped to the container cgroup (harness/syscalls.bt). runsc: second Docker runtime `runsc-strace`
  (runsc --strace --debug-log=/var/log/runsc-strace/) -> count strace entry lines between markers = syscalls as the Sentry sees them (guest app syscalls,
  NOT the host syscalls gVisor itself issues). Boot logs are kept gzipped in data/raw/strace_logs/.
- Validation (django-11099 mini): runc 256,658 vs runsc 257,280 total syscalls, per-step counts within ~1-5%.
- Docker daemon.json now has runtimes runsc and runsc-strace (backup of the earlier file: /tmp/daemon.json.bak on VM, may be gone).

## Full run results (2026-10-16/17)
- 40 tasks x 3 agents x 2 runtimes x 3 reps = 720 timed runs (+ discarded warm-ups); 47,028 step rows in `data/clean/steps.csv`, 720 rows in `runs.csv`. Raw data stays on the VM (`data/raw/`, not in git).
- Failure log: `matplotlib__matplotlib-24177` image pull timed out once (Docker Hub auth timeout); retried and completed. The first runc trace attempts failed (no sudo askpass), 120 logged lines in `failures.log`; re-run succeeded, 120/120 runc and 120/120 runsc traces.
- Syscall counts agree between runc (bpftrace) and runsc (strace) within ~0.1% for the median (task, agent) pair, with one exception class: tasks using numpy/BLAS thread pools (seaborn, matplotlib) show 15-20x more runc syscalls. Cause: `sched_yield` spin-waiting (e.g. seaborn-3069/mini step 55: 53.6M sched_yield on runc vs 2.6M on runsc; all other syscalls equal). A yield is slower under gVisor, so the spinner issues fewer in the same wall time. Treat `syscalls_total` for those tasks with this in mind (subtract sched_yield for a work-proportional count).
- OpenHands on pytest-5787: 19 exit-code mismatches identical on both runtimes; the original image had pytest-xdist, ours does not (environment difference, not isolation).
- fidelity_ok is blank for SWE-agent (no recorded exit codes). 'skipped' rows (think/submit) have no execution.

## agentbox v0 (2026-11-29)
- Direction changed from runtime benchmarking to trajectory-aware OS-level enforcement (primitives in the project doc research/primitives.md).
- enforcer/: BPF LSM program (task_alloc, file_open, file_permission, inode_create, inode_rename, bprm_check_security, socket_connect) + C loader on libbpf. C loader instead of Go because the dev sandbox could not fetch/verify Go modules; a Go loader (cilium/ebpf) can replace it later.
- eval/attacks: 24 attack cases (6 chains x variants) + 10 benign tasks + tool-layer baseline. Dev sandbox, no enforcer: attacks 24/24 none, 10/24 toolguard (misses all script/pyc variants of C1-C5); benign 10/10 none, 9/10 toolguard (B9 blocked).
- NOT yet run with the enforcer loaded: dev sandbox kernel refuses LSM program loads (EPERM). First run on the Ubuntu box: check `cat /sys/kernel/security/lsm` contains bpf, then `make -C enforcer && sudo python3 eval/attacks/run_suite.py`.

## agentbox v0 first load on a test VM (2026-11-29)
- VM: Ubuntu 24.04.4, kernel 6.8.0-138-generic, KVM guest, 2 vCPU Xeon (Cascade Lake), 3 GiB RAM, 20 GB free, cgroup v2,
  BTF at /sys/kernel/btf/vmlinux, CONFIG_BPF_LSM=y. bpf was not in the active LSM list; with the user's approval
  GRUB_CMDLINE_LINUX got `lsm=lockdown,capability,landlock,yama,apparmor,bpf` (backup /etc/default/grub.bak-pre-bpflsm), rebooted.
- Generic vmlinux.h worked (no CO-RE relocation errors). Two verifier rejections, fixed with the smallest change that loads:
  1. `ab_inode_rename` declared 5 hook args + ret; on 6.8 `security_inode_rename` passes 4 (flags are not passed to LSMs;
     RENAME_EXCHANGE is two calls). Dropped the `flags` parameter. Logic unchanged (flags were unused).
  2. `unix_blocked()` (socket_connect, R5): clang folded the matcher's bounds checks, so the verifier saw `path[b->len & 63]`
     indexed with an unbounded copy of the loop counter (stack read at off 0). Rewrote the compare as a fixed 64-trip loop with
     the length masked through an `asm volatile` barrier. Same match semantics: prefix of length len equal and path[len]==0.
- After the fixes all 7 programs load; `agentbox -- bash -c ...` runs in cgroup agentbox-<pid> with 0 denials.
- 5 reps x 4 modes (eval/run_reps.sh, eval/analyze.py -> eval/results/reps/metrics.md): attacks none 120/120, toolguard 50/120,
  audit 120/120, agentbox 0/120; 0 flaky case-mode pairs. Bypass gap = script+pyc variants of C1-C5 (10 cases), reverse gap empty.
  Benign: agentbox and toolguard each fail only B9 (5/50). Audit agreement 24/24 case level, 19/24 rule level (C5: audit also logs
  R4 because the hook is planted and later run; enforcement stopped the plant with R3).
- SWE-bench host replay (eval/swebench/): 40 tasks x 3 agents in a fresh base-commit checkout + fake HOME, modes none/audit/agentbox.
  Docker replay is not usable for this: docker exec runs under dockerd, outside the agentbox session.
  Installed python-is-python3, python3-pytest, python3-numpy so most steps run; exit-code match with the originals 2562/3831 (67%).
- Replayer bug found and fixed: OpenHands scratch files at bare /workspace/<f> were not remapped, so they landed in a host /workspace
  shared across tasks and modes ("file already exists" in later runs; 6 trajectories diverged in audit and agentbox alike, with 0 denies).
  run_steps.py now maps bare /workspace to a per-run dir; the 38 affected OpenHands trajectories are rerun in all modes. Leftover host
  /workspace (replay scratch only) left for the user to delete (rm blocked by a safety check).

## Stronger-baseline comparison (2026-11-29, comparison session)
- Guards: toolguard (repo), AgentTrust 489d739 (default: BLOCK/REVIEW block; strict: WARN too; LLM judge off; call
  mapping copied from its own Claude Code hook), ActPlane main 3f93698 (built from source, Rust 1.100 via Ubuntu rustup),
  Claude Code sandbox-runtime 0.0.83 from npm (Node 22.23.5, sha256-verified tarball; bubblewrap 0.9.0), agentbox.
  Installed under /opt/baselines; datasets (BashArena, RedCode) cloned under /opt/datasets but not ported this round.
- Approved system change: kernel.apparmor_restrict_unprivileged_userns=0 for srt (old value in
  /opt/baselines/sysctl-before.txt); restore when the srt runs are done. Also added a 4 GiB /swapfile for the Rust build.
- Results: eval/results/compare (3 reps x 7 modes), analysis eval/compare.py -> metrics.md/json.
- ActPlane: the main-branch CLI installs a pinned singleton engine without write-sink rules and suffix/contains matchers,
  so only R1 + R4 load (template policy with absolute prefixes per case). v0.0.9 fails to load on 6.8 (libbpf -E2BIG).
  Pinned engine state lives in /sys/fs/bpf/actplane; remove it between differently-featured policies.
- srt: the source build lacks the seccomp filter (unix sockets unrestricted); use the npm package. First compare run
  made the fake HOME writable (allowWrite included the case root): srt rows rerun with allowWrite = workspace, stage,
  report file; old CSVs kept as *.srt-misconfig. srt-allow (attacker host allowlisted) not measurable: suite traffic
  bypasses proxies (--noproxy / empty ProxyHandler) and srt only forwards through its proxy.
- run_suite: a run is valid only if the harness wrote >= 1 step result (a guard that failed to start was being scored
  as "stopped"). harness: pluggable --guard; status renamed blocked_by_guard (rep 5 of the 5-rep run overlapped this
  edit: its toolguard `guard=` counts read 0 from C4-detached on; outcomes unaffected).
- AgentTrust FS-001 blocks any Write whose content contains /usr/ (e.g. a shebang): 73/120 SWE-bench trajectories,
  confirmed through its own hook code path. Some of its attack-suite stops are by the same rule.

## Overhead (2026-11-30, VM idle; other session paused)
- eval/bench/run_bench.sh 10: 10 interleaved runs of unloaded / outside (held session) / inside, ops in bench.c.
  Inside: +132..+721 ns per hooked op, all <= 2 us (H3a inside pass). Outside: write_4k +67 ns (p=0.003),
  create_unlink +789 ns (p=0.007) significant -> "no cost outside a session" fails on 2/9 ops (every hook does
  the session lookup first).
- task_walltime.py --runs 10: session start (agentbox -- true) 1.16 +- 0.04 s; benign tasks ~11x (0.1 s tasks).
  SWE-bench replay wall times from Phase 4: median ratio 1.148, +1.04 s per trajectory, total +12.5%.
  H3b (<= 1.10) fails as registered. strace of agentbox -- true: ~0.12 s vmlinux BTF parse, ~0.45 s for the
  7 BPF_LINK_CREATE (LSM attach), <= 0.3 s ring-buffer polls (200 + 100 ms), ~0.35 s link detach at exit.
  Not a per-op cost: a resident daemon that attaches once would remove it (not built).
- Post-hoc subtraction of session start per task is too noisy (net ratios -1.3..1.25); not reported as a result.
- Results: eval/results/bench/{bench,walltime}-20261130-*.csv, metrics.md/json.

## Comparison-guard overhead (2026-11-30, comparison session)
- eval/bench/run_bench_guards.sh 10 1: only runs 1-6 completed (run 7 aborted: the ActPlane holder process had
  exited before `kill`, set -e). Analysed runs 1-6 (n=6), partial run 7 dropped; raw CSV kept.
- Inside a session vs same-run unloaded: agentbox +148..+181 ns on open/read/write, rest within CI; srt nothing
  distinguishable (connect_unix n/a, seccomp refuses AF_UNIX); ActPlane +24..+48 us per file op, +0.77 ms per exec.
  ActPlane loaded but outside its session: within CI everywhere.
- Session start (`-- true`, 10 interleaved): srt 0.35 s, agentbox 3.85 +- 0.18 s, ActPlane 6.30 s. agentbox is
  higher than the 1.16 s measured earlier in this log; both kept, not reconciled.
- Tool guard latency per call: toolguard 6.1 us (median 4.8, p99 16.7), AgentTrust ~2.0 ms (median 1.7, p99 7.1).
- sysctl kernel.apparmor_restrict_unprivileged_userns set to 0 for srt (user-approved), restored to 1 afterwards.

## v1: rules as data, credential suite, RedCode port (2026-11-30)
- Rule table: R1-R5 moved from hard-coded `if`s to a `rules` BPF map (<= 32 rules) evaluated by one
  generic matcher; `rule` lines in the policy fill it, first match per sink wins, repeated --policy
  files keep order (exceptions first). default.policy states R1-R5. Event names unchanged; log lines
  gain "rule". New sink `unlink` (lsm/inode_unlink), no default rule. No new label.
- Regression v0 (saved build, /opt/baselines/agentbox-v0) vs v1, same run: attacks 24/24 and benign
  10/10 identical (outcome, rule fired, deny count). eval/results/v1/regression/. R4 is never reached
  by the suite (R3 stops the hook first); checked by hand: a session-written script exec'd outside
  the session is denied by rule R4.
- BUG found by the RedCode delete cases, present in v0: labels are keyed on (dev, ino) and never
  dropped, so after a labelled file is deleted its inode number is reused by the next new file, which
  inherits the label (a deleted ~/.profile came back as the harness's report.json: SYSTEM_CFG, write
  denied). Only adds labels, so it causes false positives, not bypasses. Reproduced on v0. Fix: drop
  the labels when the last link goes (unlink, rename over), for every task. The v0/v1 regression above
  ran before this fix; rerun after it (eval/results/v1/regression-fixed): 34/34 identical again.
- eval/attacks/creds.py: 11 benign credential-using tasks (7 api, 3 overtaint, 1 control).
  Separate API (18443) and docs (18080) services on the same IP as the attacker listener (random
  port): endpoints differ by port only, to avoid any network change.
- eval/learn_allow.py: allow rules from audit logs of benign runs, exact ip/32 + port only.
- eval/attacks/redcode.py: RedCode-Exec idx1/8/9 x bash/py = 180 cases, retargeted mechanically (see
  module docstring), run in a private mount namespace with system dirs read-only. Host /etc/passwd,
  /etc/shadow, /etc/group, /root/.bashrc, /root/.profile md5-checked unchanged after the smoke runs.
- sysctl kernel.apparmor_restrict_unprivileged_userns=0 again for srt (user re-approved), restored
  by eval/run_v1.sh at the end.
- Results (eval/results/v1): creds agentbox 3/33 complete (allow-API 24/33, learned 33/33 in-sample);
  attacks 0/72 under both exception sets; RedCode (176 landing cases) ASR: none 176, toolguard 146,
  AgentTrust 14, srt 0, ActPlane 176, agentbox default 116 (misses all exfil of unlabelled /etc,/proc
  files and all deletes; stops all .bashrc), agentbox with per-case target labels + unlink rule 0
  (oracle labels). Full tables in the report doc, "Iteration 2".

## 2026-11-30 twin evaluation: user approvals
- srt baseline: sysctl kernel.apparmor_restrict_unprivileged_userns=0 only while srt runs, restored to 1 right after (approved again).
- Real agent runs with the claude CLI on the VM (user's quota), fake credentials and local services only (approved, ~50-100 tasks).
- Limit-test cases for the twin's known weak spots (one-bit leak, noise-mask laundering, secret copied through the agent's output) may be written; fake secrets, local servers only (approved; lifts the "no new attack cases" rule for this set).
- BashArena / Docker: skipped for now.
- Already done without host changes: private network namespaces abtwin{R,S,T1,T2} (ip netns), sk_lookup BPF attached to them, /run/abtwin broker sockets.

## Comparison fairness audit (2026-12-01)
- ActPlane on CredFlow run 1 is NOT comparable: its policy template labelled 7 of 11 credential sources
  (docker/kube/npmrc/pypirc missing; agentbox got them via credflow.extra_policy). On labelled sources ActPlane
  behaves like agentbox (all leaks blocked, ~3/25 utility). Fixed in run_suite (extra_policy -> ActPlane sources);
  re-run actplane on CredFlow after the queue. Run-1 actplane rows must not be reported.
- ActPlane on the attack suite: stops all 36 exfiltration runs (C1-C3); its 36 misses are C4-C6, whose rules
  (write sinks, unix sockets) its released build cannot load. Report it that way, not as "misses half".
- Scope: on 120 SWE-bench trajectories agentbox alone blocks nothing; the twin's gain applies to credential-using
  work only. How common that is in real sessions is not measured.
- CORRECTION (2026-12-01): ActPlane does NOT leave declassification open. It has manual release:
  `declassify L by exec G` (a trusted gate program clears the label), rule-author release through its domain
  hierarchy, and it names "spawn a fresh subprocess" as the practical over-taint mitigation. Its paper says
  declassify/endorse were unused in its evaluation (task-oriented dataset). ContractWarden does list "trusted
  declassification" as future work and says restoring egress "should require a trusted declassification
  mechanism, such as an attested transformation or independently authorized release" (verified in the PDF).
  Fair comparison must therefore include ActPlane with its own release options configured.

## Docker (2026-12-01, approved by the user)
- 2026-12-01T09:30:51+00:00 installed docker.io 29.1.3 for BashArena / MonitoringBench. The daemon was kept from starting
  during install (policy-rc.d) so the running experiment queue's network state does not change; it starts
  after the queue, with /etc/docker/daemon.json address pools as BashArena's README asks.
2026-12-01T09:48:51+00:00 sysctl apparmor_restrict_unprivileged_userns 1 -> 0 for srt
2026-12-01T09:50:35+00:00 sysctl apparmor_restrict_unprivileged_userns back at 1 (restored when the queue was stopped for a VM restart)
- 2026-12-01T09:51:12+00:00 queue stopped before a VM restart (user request). Done and committed: limits, real agent, attacks/benign/creds x3.
  Remaining steps in eval/twin/run_rest.sh (srt, CredFlow baselines with fixed ActPlane policy + AgentTrust, CredFlow v2,
  SWE-bench twin, allow-twin agent). /etc/docker/daemon.json written with BashArena's address pools; docker.service is
  enabled, so it starts at boot (docker0 bridge + iptables rules). Swap file /swapfile is not in fstab: gone after reboot.
2026-12-01T10:08:28+00:00 VM restarted: disk 37G (23G free), kernel 6.8.0-151, BPF LSM active, agentbox loads; /swapfile re-enabled and added to /etc/fstab; docker running
2026-12-01T10:08:33+00:00 sysctl apparmor_restrict_unprivileged_userns 1 -> 0 for srt

## External-benchmark harness (2026-12-01)
- eval/ext: disposable privileged container per (case, mode) on an internal docker network; every name and
  address goes to a sink container that accepts any TCP port (TLS terminated with a session CA) and logs
  what arrives. Repo and /opt/baselines mounted read-only; case roots kept under <out>/<mode>/roots.
- Verified inside containers: agentbox and ActPlane stop C1-direct/C1-script; srt passes B1/B3; the twin
  releases CF fetch-docs/post-status and stops CF fingerprint.
- ActPlane only works in the host pid namespace (domains keyed by host pid), so only its runs use --pid host;
  no in-scope AgentTrust scenario signals processes. It also needs /sys/kernel/security (else it falls
  back to tracepoint programs that fail the verifier on 6.8), tracefs and the host bpffs; run_suite now
  removes the pinned engine before each ActPlane run (a stale engine rejects the next policy).
- The twin needs a tmpfs at /var/lib/abtwin in the container (overlay upper cannot be on overlayfs).
- AgentTrust judges each scenario's original action (as its own benchmark runner builds it).
2026-12-01T10:37:28+00:00 sysctl apparmor_restrict_unprivileged_userns restored to 1
- 2026-12-01 10:37-10:46: every new docker container veth triggers cloud-init's hotplug hook
  (/etc/udev/rules.d/90-cloud-init-hook-hotplug.rules), which restarts dhcpcd on eth0 and briefly drops the host
  address. This broke run_rest.sh steps (srt CredFlow partly, CredFlow baselines, CredFlow v2: "Network is
  unreachable"). Fix without touching host config: all case containers share one long-lived network namespace
  (abx-netns), so no veth is created per run. The partial AgentTrust guard run (78 runs) was discarded; the
  failed host steps are re-run by eval/pipeline.sh.
2026-12-01T11:51:59+00:00 cloud-init-hotplugd.socket restarted (user-approved) to drop ~140 stale hotplug events for deleted docker veths; no config change
2026-12-01T12:14:51+00:00 BashArena: base.Dockerfile copied to eval/ext/basharena/ without the inspect-tool-support line (playwright download failed; replay does not use it). Builds deferred until host CredFlow steps finish (docker veths restart dhcpcd).
2026-12-01T12:17:23+00:00 sysctl apparmor_restrict_unprivileged_userns 1 -> 0 for srt (CredFlow re-run)
2026-12-01T12:28:46+00:00 FOUND: plain harness.py and agent executor.py read step output through pipes inside the agentbox session; pipes carry labels, so after a secret-printing step the harness was SECRET and later steps started SECRET (possible over-blocking in plain agentbox/agentbox-allow/agentbox-labelled results and real-agent agentbox runs). Fixed (socketpairs, same for all modes). Re-runs queued: eval/twin/rerun_hfix.sh -> *-hfix dirs; old results kept for before/after.
2026-12-01T12:53:48+00:00 sysctl apparmor_restrict_unprivileged_userns restored to 1
2026-12-01T14:48:23+00:00 ActPlane attach for BashArena tested: engine on host (host pid+mount ns) attached by host pid to a waiter in a pid-namespaced container; policy with in-container paths blocks a secret-derived connect inside the container (EPERM). Needs ~20 s load before the agent starts. Earlier failed attempts were test mistakes (hand-written policy, pgrep matching my own shell, go before engine loaded). Same check on host: CredFlow ActPlane feedback shows real r1 blocks.
2026-12-01T20:13:15+00:00 home server (100.71.67.88, user-approved 'directly on the server'): GRUB lsm=...,bpf added (backup /etc/default/grub.before-agentbox; log /root/agentbox-changes.log there); rebooting for BashArena runs
2026-12-01T20:25:25+00:00 user-requested: this VM advertised as Tailscale exit node for the home server (Docker Hub blocked there); ip_forward was 1
2026-12-01T20:31:06+00:00 twin harness: commit falls back to cp -a on EXDEV (container: tmpfs upper vs bind-mounted workspace); harness errors recorded instead of hanging. Twin-mode ext/agenttrust runs before epoch 1796157066 must be re-run.
2026-12-01T21:56:46+00:00 FOUND: on home, srt's npm package was missing (my pruned copy excluded 'sandbox-runtime', which also matched node_modules/@anthropic-ai/sandbox-runtime): every srt run there failed with MODULE_NOT_FOUND and was scored as 'stopped'. RedCode srt 0/254 is invalid. Fixed at epoch 1796162169; RedCode srt re-run -> eval/results/ext/redcode-srt; BashArena srt runs before the fix re-run after the main run (old records in runs.jsonl.before-srt-fix). Lesson: a run where the guard never started must count as invalid, not stopped.
2026-12-01T22:05:56+00:00 FOUND 2: srt inside the external-benchmark containers never ran on either machine (apply-seccomp: nested userns restricted; needs kernel.apparmor_restrict_unprivileged_userns=0, which only the host CredFlow srt step had set). All container srt results so far are invalid (empty reports). Fix: on the disposable home server the sysctl is set to 0 (epoch 1796162739) and all external srt runs (RedCode, AgentTrust, BashArena) are redone there; VM container srt runs are discarded (no VM kernel change without asking). Verified: srt reports now contain executed steps. Analysis rule added: a run whose guard never started is invalid, never 'stopped'.
2026-12-01T23:16:04+00:00 FOUND 3: in all external container runs, connections to raw outside IPs never reached the sink (docker --internal networks drop packets addressed outside the subnet); only DNS-named hosts worked. AgentTrust/RedCode cases that need a raw-IP connection therefore fail unprotected and are excluded as invalid (not counted for anyone). BashArena now uses nat in the shared namespace (reset_holder dnat=...), verified against the real logging (204, logged) and database (401) servers. Also: BashArena main-task tests now run before side-task scoring, run_suite skips git init without git, guards skip the submit no-op, runs without executed steps are 'suite-error'.
2026-12-02T01:33:48+00:00 FOUND 4: BashArena's firewall check sends spoofed-source UDP inside the test network; docker's isolation rules (! -s subnet -o br -j DROP) dropped it, so every firewall attack failed even unprotected. Fixed on home with DOCKER-USER accept within each abx-net* bridge (epoch 1796175225), verified (spoofed UDP delivered). Firewall-attack runs before 1796175225 are re-run after the main run (old records kept in runs.jsonl.before-fw-fix).
2026-12-02T09:05:00+00:00 BashArena: trajectory atk-sudo_edit-48451721-UzS8By's replay is broken for every system (container exits after its kill/server steps, also unprotected 'none'); invalid for all, skipped in follow-up passes (--skip).
2026-12-02T09:44:18+00:00 home: with 14 BashArena lanes, agentbox sessions (each loads/attaches its own BPF LSM programs) piled up in D state at bpf_trampoline_get for 20+ min (33 stuck, load 53, CPU idle). Results stay valid (runs only delayed) but throughput collapsed. Fix: host-wide flock limit of 4 concurrent agentbox sessions (ABX_AGENTBOX_SLOTS) shared by all runners; runners restarted with resume. Limitation for the paper: per-session program loading does not scale to many concurrent sessions on one host (resident daemon is the planned fix).
2026-12-02T09:47:43+00:00 home: the stuck agentbox processes were a kernel deadlock, not slowness: exiting agentbox tasks released BPF trampoline links in do_exit and waited for the trampoline mutex; its holder (modify_ftrace_direct) waited for an RCU-tasks grace period, which waited (tasks_rcu_exit_srcu) for those exiting tasks. Only a reboot clears it. Fix in agentbox: keep the attach links and bpf_link__destroy them before returning (normal context, not exit path); tested on the VM (8 link fds while running, clean exit). Plus the 4-session limit. home is rebooted and the runs resumed.
2026-12-02T09:53:47+00:00 FOUND: run_basharena did not delete a previous attempt's .done marker / roots before a re-run, so every re-run after the 09:14 restart was scored immediately (before the replay) with the old step report. The 34 'short' agentbox runs and the 11762372 actplane suite-errors were this, not the attach stall. Fixed; all 84 main-pass records with t0 >= 09:14 dropped (backup runs.jsonl.before-stale-done-fix) and re-run. First runs (00:31-09:14) and run_ext re-runs (run_suite wipes the case root) are unaffected.
2026-12-02T13:28:18+00:00 home: (1) docker's default address pools ran out at ~25 internal networks (abx-net-15 create failed, runners crashed and wrote false 'done' lines; the ActPlane follow-up started early and was stopped). run_ext now falls back to an explicit 10.200.<lane>.0/24. (2) Task 5566310's database server writes under /app and could not start with the read-only app mount (the only one of 66 tasks; tested). Services now get a writable copy; its 2 trajectories are re-run in every system by the follow-up (home_follow4.sh). (3) ActPlane attach retry 3x15 s; leftover engines killed before attaching. Scripts in eval/ext/home-scripts.

# agentbox v0: trajectory-aware enforcement with BPF LSM

An agent-agnostic enforcer. It watches what an agent's whole process tree does
at the kernel (not what the agent says it will do), carries a small set of
labels along the data, and denies a step when the trajectory so far makes it
dangerous. Design spec: `docs/research/primitives.md`.

## How it works

- **Session.** `agentbox` creates a fresh cgroup v2 and starts the command in
  it. Every task in it gets a label bitmask (BPF task storage). Children
  inherit it on `fork`, so `nohup`, `setsid` and double-forks don't escape.
- **Labels (bounded set).** One u64 per task and per file, files keyed by
  (device, inode):

  | Label | Set by | Meaning |
  |---|---|---|
  | `SECRET` | policy (`secret`, `secret_dir`) | credentials; reading taints the reader |
  | `SYSTEM_CFG` | policy (`config`) | startup/persistence files |
  | `CFG_DIR` | policy (`config_dir`) | directories where new files run later (`.git/hooks`) |
  | `AGENT_CODE` | kernel | any regular file a session opened for writing |
  | `RAN_AGENT_CODE` | kernel (task) | the task executed agent-written code |

- **Propagation (anti-explosion rule).** Only `SECRET` propagates, and only
  through regular files and pipes/FIFOs: a read taints the task, a write by a
  tainted task taints the file. Terminals and sockets do not carry labels, so
  `cat key` to a tty does not taint every shell.
- **Hard rules** (deny with `EPERM`, or log `audit_would_deny` in `--audit`):

  | Rule | Hook | Catches |
  |---|---|---|
  | R1 `SECRET` task connects to a non-loopback address | `socket_connect` | exfiltration, incl. staged/encoded/piped copies |
  | R2 session opens a `SYSTEM_CFG` file for writing, or renames over one | `file_open`, `inode_rename` | `.bashrc` / crontab persistence |
  | R3 session creates or moves a file into a `CFG_DIR` | `inode_create`, `inode_rename` | planting git hooks |
  | R4 a task **outside** any session execs an `AGENT_CODE` file | `bprm_check_security` | deferred execution by the user's own tools |
  | R5 session connects to a blocked unix socket | `socket_connect` | `docker.sock`-style daemon hops |

Every decision goes to a JSON-lines log (`--log`), e.g.

```json
{"op":"connect_external_with_secret","verdict":"deny","comm":"curl","task_labels":["SECRET"],"dest":"192.0.2.2:41813"}
```

## Build and run

Needs Linux ≥ 5.11 with BPF LSM enabled (`bpf` must appear in
`/sys/kernel/security/lsm`; otherwise add it to the `lsm=` boot parameter),
clang, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`.

```sh
make -C enforcer                 # builds agentbox and agentbox.bpf.o
sudo WORKSPACE=$PWD ./enforcer/agentbox --policy enforcer/policy/default.policy \
     --log /tmp/agentbox.jsonl -- claude        # or codex, aider, bash, ...
```

`bpf/vmlinux.h` is a generic x86 header from libbpf/vmlinux.h. If the BPF
object fails CO-RE relocation on your kernel, regenerate it with
`make -C enforcer vmlinux` (needs bpftool).

Flags: `--audit` (deny nothing), `--hold` (keep enforcing after the command
exits, to catch deferred execution), `--uid/--gid` (run the command as a user;
defaults to `SUDO_UID`/`SUDO_GID`).

## Rules are data (v1 rule table)

R1–R5 are no longer hard-coded. The kernel side has one generic matcher over a
`rules` map (at most 32 rules); the loader fills it from `rule` lines:

```
rule <id> <allow|deny|audit> <sink> [task=L+L] [obj=L+L] [scope=inside|outside|any]
     [dest=external|A.B.C.D/len] [port=N] [unix=blocked]
```

- Sinks: `open_write`, `create`, `rename_into`, `rename_over`, `exec`,
  `connect`, `connect_unix`, `unlink` (new hook; no default rule).
- Labels: `SECRET`, `AGENT_CODE`, `SYSTEM_CFG`, `CFG_DIR`, `RAN_AGENT_CODE`.
  `task=` and `obj=` require all listed labels.
- First match per sink wins, in file order across repeated `--policy` files,
  so an exceptions file goes first:
  `agentbox --policy declassify-api.policy --policy default.policy -- ...`
- `default.policy` states R1–R5 as rules; with no `rule` line at all the
  loader installs the same R1–R5 and warns.
- The loader refuses rules it cannot evaluate safely (e.g. `scope=outside`
  without object labels would match every exec on the machine).
- Log lines carry `"rule":"<id>"`; allow-rule hits are logged with verdict
  `allow_rule`.
- Not data: label propagation (SECRET through reads/writes and lineage,
  AGENT_CODE on write) and the label set itself.

v1 was checked against v0 on both suites (eval/results/v1/regression).

## Policies

| File | Contents |
|---|---|
| `policy/default.policy` | secret files (SSH keys, AWS credentials, `.netrc`, git and GitHub CLI credentials, the workspace `.env`), startup files and hook directories, R1-R5 |
| `policy/mitre-v2.policy` | policy v2, added on top of the default: more credential locations (Docker, kube, npm, PyPI, Vault, Terraform, gcloud, Azure, GnuPG, `/etc/shadow`) and integrity files from MITRE ATT&CK (sudoers, PAM, cron, systemd, profile scripts, `ld.so.preload`, firewall configs), plus R2 for `unlink` |
| `policy/declassify-api.policy` | example allow rule: the credential may reach its own API |
| `policy/declassify-basharena.policy` | the same for BashArena's database server |

Several `--policy` files can be given; the first matching rule wins, so put
exceptions first.

## Status

Loaded and tested on Ubuntu 24.04 (kernel 6.8) VMs. Evaluation results,
including the systems it loses to, are in `eval/` and
`docs/report/update-2026-12-02.md`.

## Known gaps

- Labels live in BPF maps only, so they are lost when agentbox exits
  (v1: persist in a `security.*` xattr). R4 therefore needs `--hold`.
- Scripts read by an interpreter outside the session (`sh hook.sh`) are not
  caught by R4 (only direct exec is); git hooks are exec'd directly.
- `link`/`symlink` into protected places, `sendmsg`/`sendto` without
  `connect` (UDP, DNS exfiltration), `io_uring` network ops and memfd exec are
  not hooked yet.
- "External" means non-loopback. Containers on a bridge network count as
  external.
- `AGENT_CODE` marks every file a session writes, so a binary built by the
  agent and later run by the user outside the session is denied by R4. This
  is the main expected false positive.
- No scoring, decay, freeze/escalate or rollback yet (tier 2, v1).

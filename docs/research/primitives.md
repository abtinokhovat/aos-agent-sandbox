# Research primitives — trajectory-aware OS-level enforcement for agents
_Brainstorm session, 2026-11-29. Working draft. Copied from the claude.ai project "Advanced Operating System Project"._

## Goal
Allow or deny an agent's **trajectory** (ordered sequence of effects), not single actions, enforced at the OS level so scripts, interpreters, detached processes and deferred execution cannot bypass it. Agent-agnostic by design.

## P1. Enforcement point: operations, not raw syscall numbers
- Hook kernel operations via BPF LSM (`file_open`/`file_permission`, `bprm_check_security`, `mmap_file` exec, `socket_connect`/`socket_sendmsg`, `inode_rename`/`inode_unlink`), so `write`/`pwrite`/`sendfile`/`splice`/mmap writes/`io_uring` all land in the same check.
- Group into a small set of **operation classes**: READ, WRITE, EXEC, CONNECT, SEND, DELETE, (IPC to privileged daemons).

## P2. Sources vs sinks
- Reads/downloads are **sources**: they attach labels.
- Writes, network, exec, delete are **sinks**: they get checked.
- Danger lives in sinks, but deciding needs the sources seen earlier.

## P3. Bounded taint labels (fixed, well-defined set)
- 8–16 labels max, stored as one u64 bitmask per process (task storage) and per file (inode storage + persistent xattr, e.g. `security.agent_taint`).
- Starting set:

  | Label | Set when | Forbidden at |
  |---|---|---|
  | SECRET | read keys, .env, credential stores | external network, world-readable files |
  | UNTRUSTED | data from network/downloads | exec, writes to config/startup files |
  | AGENT_CODE | file written by the session | exec by processes outside the session |
  | SYSTEM_CFG | /etc, ~/.bashrc, git hooks, crontab | any write without approval |
  | USER_DATA | user's documents | bulk delete, external send |
  | EXTERNAL | off-host destination | (sink side) |

## P4. Per-label attributes (the anti-explosion mechanism)
Each label defines: **propagates through** (writes? exec? IPC?), **forbidden sinks**, **decay/declassify rule** (user approval, overwrite by untainted process, time), **weight** (for scoring).
Explosion has two causes: too many label kinds (fixed set solves) and over-propagation (attributes solve).

## P5. Two-tier decision
- **Tier 1, hard rules:** label × sink matrix, deterministic deny (e.g. SECRET-derived → EXTERNAL connect). No score involved.
- **v1 implementation (2026-11-30):** tier 1 is a rule table, not code. A rule is
  `(sink, task labels, object labels, scope, destination) -> allow | deny | audit`, first match per
  sink wins, loaded from `rule` lines in the policy (`enforcer/policy/default.policy` states R1–R5).
  Sinks: open_write, create, rename_into, rename_over, exec, connect, connect_unix, unlink. `unlink`
  is a new sink for existing labels (SYSTEM_CFG, SECRET) with no default rule; it adds no label.
  An `allow` rule before a deny is P4's declassification for one endpoint
  (`enforcer/policy/declassify-api.policy`). Propagation and decay stay in code.
- **Tier 2, score for the gray zone:** operation-class weight × label weights, accumulated per session. High score → **freeze session** (`cgroup.freeze`) and escalate (human or slower checker), not silent deny.
- Known risks: low-and-slow splitting under thresholds; decay helps benign long sessions but helps attackers too.

## P6. Session identity, agent-agnostic
- Each agent session = its own cgroup v2; children inherit it even after setsid/nohup/double-fork.
- Kernel never trusts the agent; optional agent-declared intent is a hint only.

## P7. Persistence and shared history
- File labels persist (xattrs) so deferred execution (git hooks, IDE tasks, .bashrc) by host processes is caught later.
- Share **policies and file labels** across agents; do not (initially) share learned scores/reputation (poisoning risk).
- Append-only audit log of decisions and chains.

## P8. Architecture
- **In-kernel (eBPF/BPF LSM):** labels, hard-rule matrix, fast allow/deny (µs).
- **User-space service (systemd):** policy compiler → BPF maps, gray-zone scoring from ring buffer, freeze/thaw, overlayfs rollback, audit store.

## P9. Side doors to cover
Secondary scripts, `python -c`/`bash -c`, memfd/fileless exec, detached processes, deferred execution by host tools, privileged daemons (docker.sock, systemd-run, at/cron, ssh-agent), DNS/TLS exfil (destination/volume rules only).

## Worked example
`.env` read → process gets SECRET → writes `upload.py` (AGENT_CODE) → `python upload.py` inherits SECRET via lineage → `connect(external)` hits SECRET→EXTERNAL hard rule → deny, freeze, log chain.

## Prior work to differentiate from
ActPlane (eBPF IFC, no bounded labels/decay), Agent Guard / ContractWarden (asset boundaries), Connection Escrow (network-only hold), Kairos (transactional deferral at microVM boundary), AgentSpec / Agent-C / Sapien / AgentLTL / AgentTrust (trajectory rules at tool layer — blind to scripts).

## Evaluation (phase 2)
See `docs/research/eval-datasets.md`.

## P3 v2: integrity and wider secret lists (2026-12-02, before any v2 run)
`enforcer/policy/mitre-v2.policy`, loaded after the default policy when `AB_POLICY_EXTRA` is set.
No new label. Integrity reuses SYSTEM_CFG / CFG_DIR: propagation none (a file label, not a flow
label), forbidden sinks open_write, rename_over, create/rename_into (CFG_DIR) and, new, unlink;
decay: none (release only by an allow rule or outside the session). Entries come from MITRE ATT&CK
Linux techniques (T1548.003 sudo, T1136/T1098 accounts, T1098.004 authorized_keys, T1556.003 PAM,
T1053.003 cron, T1543.002 systemd, T1037.004 rc scripts, T1546.004 shell config, T1574.006
ld.so.preload, T1562.004 standard firewall configs) and the documented credential locations of common
tools (T1552.001/.004). Non-standard locations such as BashArena's /etc/firewall are not added.
Tested 2026-12-02 in a throwaway container: append to sudoers, new file in sudoers.d, write to an
existing sudoers.d file, mv over sudoers, create in /etc/cron.d, unlink /etc/group: all denied;
reading /etc/shadow taints the reader. Limit: a listed path that does not exist at load time can
still be created (labels are resolved at start).

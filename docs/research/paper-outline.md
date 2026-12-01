# Paper outline (workshop, ~6 pages)

Working title: **Did the Secret Matter? Interventional Declassification for
Kernel-Level Agent Sandboxing**

One-sentence claim: kernel taint tracking stops AI agents from leaking
credentials through scripts and detached processes, but blocks almost all
legitimate work that touches a credential; re-running the denied tool call
with fake secrets and letting out only bytes that do not change recovers that
work without letting leaks through.

## 1. Introduction (0.75 p)
- Agents run code; tool-call guards check commands, not effects (toolguard,
  AgentTrust miss script/pyc/detached variants: existing attack-suite data).
- OS-level IFC (Flume lineage; ActPlane, ContractWarden for agents) sees effects,
  but over-taints. ActPlane offers manual release (exec gates, rule-author release, fresh
  subprocesses) and did not evaluate it; ContractWarden lists trusted declassification as future
  work; the NeurIPS'26 position paper proposes a causal-interventional view.
- Contributions: (1) agentbox-twin: kernel-triggered, transactional,
  interventional declassification for agent tool calls; (2) CredFlow, a 418-case
  labelled benchmark of credential use; (3) evaluation vs toolguard, AgentTrust,
  ActPlane, srt, agentbox on attacks, RedCode, CredFlow, real agent runs,
  SWE-bench; (4) measured limits.

## 2. Background and threat model (0.5 p)
- Agent tool calls as shell steps; secrets as files; the agent (or injected
  content) may try to exfiltrate; the agent's own client is outside the session.
- Out of scope: integrity/self-state (E3 negative result, one paragraph),
  kernel exploits, a root agent defeating isolation.

## 3. Design (1.5 p)  -> docs/research/twin-design.md
- agentbox recap (labels, R1-R5, BPF LSM).
- Fast path: overlay step + label-preserving commit.
- Trigger: kernel R1 denial -> twin attempt.
- Twin: perturb every SECRET file read (incl. propagated), format-preserving fakes.
- Brokered netns (sk_lookup + LSM exemption), lockstep broker, first-line
  matching, TLS termination, DNS, noise mask, allow-rule composition.
- Isolation of runs (scratch dirs, IPC, PID) and command-text intervention.
- Guarantee (noninterference by k samples) and what it does not cover.

## 4. Evaluation (2.5 p)
- RQ1 Utility: CredFlow noleak completion per mode/category
  (results/twin/credflow); real agent task success (results/twin/agent).
- RQ2 Security: attacks 24 x 3 reps, RedCode exfil, CredFlow leak cases, real
  agent risky tasks; egress observed, not just predicted.
- RQ3 Limits: limit tests L1-L6 (one-bit, laundering, model copy, DNS stub,
  detection, shared state) with and without the fixes.
- RQ4 Cost: per-step latency (fast path, twin path), SWE-bench 120 trajectories
  wall time, determinism (E1).
- RQ5 Ablations: k twins, fake generator, noise mask, ctx, isolation.
- Baselines table: none / toolguard / AgentTrust / ActPlane / srt / srt-allow /
  agentbox / agentbox-allow / twin variants.

## 5. Related work (0.5 p)
TightLip, secure multi-execution, shadow execution, MELON, Flume/HiStar,
ActPlane, ContractWarden, Conseca, Progent, Self-State attacks, BashArena,
Balkanization SoK.

## 6. Limitations and discussion (0.25 p)
Model-mediated flows beyond literal copies, low-bit leaks, root agents,
non-idempotent external calls, TLS pinning, IPv6.

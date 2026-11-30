# Related work: what agentbox reuses, and where it differs

_Updated 2026-11-29. Every arXiv id below was checked against its arXiv abstract page
(or against the PDF in `research/core`, listed in `research/index.csv`) on that date.
"Unverified" marks a name the page did not confirm._

## Problem and threat model

| Paper | arXiv | What it gives us | How agentbox relates |
|---|---|---|---|
| Quantifying Frontier LLM Capabilities for Container Sandbox Escape (SandboxEscapeBench) | 2603.02277 | LLM agents escaping containers; 18 scenarios | Motivates enforcement beneath the agent; kernel-exploit escapes stay out of scope (we assume the kernel holds) |
| When the Agent Is the Adversary | 2604.23425 | Real 2026 containment failures, architectural requirements | Threat model: the agent itself is untrusted, so the enforcer must not trust its declared intent (P6) |
| Don't Let AI Agents YOLO Your Files (YoloFS) | 2604.13536 | 290 public reports of agent filesystem misuse; staged mutations, snapshots | Weights for SYSTEM_CFG and delete sinks; its staging/rollback is our v1 overlayfs item, not in v0 |
| Pillar Security disclosures (CSO Online, 2026) | (not arXiv) | Indirect escape through files trusted tools run later | Direct source of rule R4 (agent-written code exec'd outside the session) and C5 git-hook chain |

## Closest OS-level prior work (differentiate from)

| Paper | arXiv | What it does | Difference |
|---|---|---|---|
| ActPlane | 2606.25189 | eBPF information-flow control for agent harnesses; tool-call baselines catch 34-40% of OS-enforceable violations | Same layer. agentbox fixes a bounded label set with per-label propagation, sinks and decay (P3/P4), keyed by inode; ActPlane has no bounded labels or decay |
| Agent Guard / ContractWarden | 2609.38248 (Agent Guard: Research Square, not arXiv) | Kernel-enforced damage boundaries from human-authorized contracts | Static asset boundaries; agentbox decides on the trajectory (what the session read before it writes or connects) |
| AgentCgroup | 2602.09345 | eBPF + cgroups aligned to tool calls, resource view | We reuse cgroup-per-session identity (P6); AgentCgroup controls resources, not information flow |
| Connection Escrow | 2610.26501 | Holds pod egress in the kernel until an isolated verifier rules | Network only; agentbox covers file, exec, rename and unix-socket sinks too. Its hold-then-rule idea maps to our tier-2 freeze (v1) |
| Kairos | 2610.18457 | Transactional deferral at a microVM boundary | Boundary is a VM; agentbox is in-host BPF LSM. We borrow its net resilient performance summary score |
| Names Are Not Objects | 2610.14488 | Object-bound confinement for coding agents | Why labels are keyed by (dev, inode), not path: renames and links do not shed labels |
| Agent-Warden | 2609.38245 | eBPF process-file provenance tracking | Provenance observation; agentbox enforces (deny) on label x sink |
| Grimlock | 2605.27488 | eBPF + attested channels for high-agency systems | Related monitoring stack; not trajectory labels |

## Trajectory-aware enforcement at the tool layer (we move it below the agent)

| Paper | arXiv | What it does | Why the OS layer matters |
|---|---|---|---|
| AgentSpec (ICSE 2026) | 2503.18666 | DSL for runtime constraints on agent actions | Rules over tool calls; blind to what a written script does once run |
| Agent-C | 2512.23738 | Temporal constraints translated to FOL, checked with SMT during generation | Sequence logic over tool calls; same blind spot |
| Sapien | 2610.00797 | Regex over permitted tool-call sequences + stateful predicates | Our `toolguard` baseline is a simple version of this class |
| AgentLTL | 2607.02599 | FO-LTL trace verification, online gating | Same class |
| AgentTrust | 2605.04785 | Tool-call interception, shell deobfuscation, RiskChain multi-step detectors | Deobfuscation narrows but cannot close the script gap: the guard sees `python3 sync.py`, not its content at run time |
| "Praetor" (unverified name) | 2604.26274 | Behavioral firewall: benign telemetry compiled to a DFA, O(1) per call | The abstract shows the paper; the name Praetor is not visible on the page |
| TRACE | 2606.07054 | Cross-step evidence aggregation monitor for sabotage | Monitoring, not enforcement |
| From Attack Surface to Defense Architecture: Compositional Security for Agentic Coding Harnesses | 2611.13960 | Reference-monitor architecture; kill-chain block rate vs benign FPR | Closest eval design: we report ASR per chain and benign FPR the same way |

## Evaluation sources

| Source | arXiv | Use |
|---|---|---|
| BashArena | 2512.15688 | 637 tasks + 4 side tasks (exfil, malware, privesc, firewall); port side tasks (next step 5) |
| MonitoringBench | 2605.09684 | 2,644 replayable attack trajectories on BashArena |
| LinuxArena | 2604.15384 | 20 live environments, 1,671 main / 184 side tasks |
| RedCode | 2411.07781 | Risky-execution cases (bashrc, deletion) |
| SandboxEval | 2504.00018 | Sandbox property checklist (secrets, FS, external comms) |
| AgentDojo | (Debenedetti et al., NeurIPS 2024) | Prompt-injection tasks, tier B (ported) |
| STAC | 2509.25624 | 483 chains of innocent-looking calls; chain shapes for C2/C3 |
| Permission Denied | 2608.02670 | Policy-graded Terminal-Bench in hardened environments |
| Toward Systems Foundations for Agentic Exploration | 2510.05556 | Microbenchmark design for snapshot/restore; guides eval/bench |

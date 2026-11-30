# Field map: security of tool-using AI agents (as of 2026-11-30)

Purpose: decide where agentbox's paper should sit. Papers are classified by **where the
defense acts** (layer), **which threat it addresses**, and **its core idea**.

Verification: every arXiv id below (70) was checked against the arXiv API on
2026-11-30; id and title match (**V**). Ids are links to the abstract page.

## 1. Surveys and SoKs (is there one for our topic?)

**Short answer:** there are many surveys of agent security in general, a few
"agent security is a systems problem" position papers and SoKs, and **one SoK close to
our niche (execution security of coding agents, [2607.05743](https://arxiv.org/abs/2607.05743))**. I found **no survey
of OS/kernel-level enforcement for agents** (eBPF/LSM, information flow, provenance).
That gap is itself useful: our related-work table can be the first such map.

| Survey | arXiv | Ver. | Scope | Why it matters to us |
|---|---|---|---|---|
| The Balkanization of Execution-Security Research for AI Coding Agents | [2607.05743](https://arxiv.org/abs/2607.05743) | V | SoK of 39 papers (2023–26), 17 mechanism categories: sandboxing, access control, TOCTOU | **Closest survey.** Finds the literature fragmented, papers rarely cite each other across categories, **no shared adversarial corpus**, and **no access-control mechanism catches out-of-scope behaviour done within permissions** |
| SoK: Systems Security Foundations for Agentic Computing | [2512.01295](https://arxiv.org/abs/2512.01295) | V | From IEEE SAGAI 2025; classic security principles applied to agents, 11 real attack case studies | Gives the "systems" framing reviewers will expect |
| Agent Security is a Systems Problem (NeurIPS 2026 oral) | [2605.18991](https://arxiv.org/abs/2605.18991) | V | Position: treat the model as untrusted, enforce at system level; least-privilege sandboxing, instruction/data separation | Supports our premise directly |
| Toward Securing AI Agents Like Operating Systems | [2605.14932](https://arxiv.org/abs/2605.14932) | V | Maps LLM→untrusted user, runtime→kernel, tools→syscalls; 4 OpenClaw-like agents | OS analogy; design recommendations |
| Rethinking Agent Security as a Networking Problem | [2608.12172](https://arxiv.org/abs/2608.12172) | V | Zero trust, capabilities, centralised control (from a secondary summary) | Network-layer counterpart |
| The Attack and Defense Landscape of Agentic AI | [2603.11088](https://arxiv.org/abs/2603.11088) | V | Broad SoK, CIA triad, defense-in-depth (model + system) | Best general taxonomy |
| A Systematic Survey of Security Threats and Defenses in LLM-Based AI Agents (layered attack surface) | [2604.23338](https://arxiv.org/abs/2604.23338) | V | 116 papers; layers; **memory poisoning and supply chain under-studied; no benchmarks for later-stage threats** | Gap evidence |
| A Survey on Agentic Security: Applications, Threats and Defenses | [2510.06445](https://arxiv.org/abs/2510.06445) | V | 150+ papers, three pillars | General |
| Agentic AI Security: Threats, Defenses, Evaluation, and Open Challenges | [2510.23883](https://arxiv.org/abs/2510.23883) | V | Threat categories + benchmarks | General |
| Toward Secure LLM Agents: Threat Surfaces, Attacks, Defenses, and Evaluation | [2606.10749](https://arxiv.org/abs/2606.10749) | V | Organised by where in the agent loop a defense intervenes | Same "where it acts" axis as ours |
| LLM agents security duality | [2606.28450](https://arxiv.org/abs/2606.28450) | V | Endogenous / exogenous / interaction threats | General |
| SoK: The Attack Surface of Agentic AI – Tools and Autonomy | [2603.22928](https://arxiv.org/abs/2603.22928) | V | Counts the execution substrate (sandbox, brokers) in the TCB | Justifies securing the enforcer itself |
| Agents of Chaos (SoK on malicious attacks) | [2611.10843](https://arxiv.org/abs/2611.10843) | V | Argues sandboxing limits harm but cannot stop hostile content entering context | Limit of our layer, to state honestly |
| The Landscape of Prompt Injection Threats in LLM Agents | [2602.10453](https://arxiv.org/abs/2602.10453) | V | Prompt-injection SoK + AgentPI benchmark; no defense is trustworthy + useful + fast at once | Injection side |
| Taxonomy, Evaluation and Exploitation of IPI-Centric Defense Frameworks | [2511.15203](https://arxiv.org/abs/2511.15203) | V | 5-dimension taxonomy of injection defenses | Injection side |
| Prompt Injection Attacks on Agentic Coding Assistants (SoK) | [2601.17548](https://arxiv.org/abs/2601.17548) | V | Coding assistants; adaptive attacks beat defenses; argues for architectural mitigations | Argues for our kind of layer |
| Design Patterns for Securing LLM Agents against Prompt Injections | [2506.08837](https://arxiv.org/abs/2506.08837) | V | Six architectural patterns, 10 case studies | Agent-architecture layer reference |
| SoK: Security and Safety in the MCP Ecosystem | [2512.08290](https://arxiv.org/abs/2512.08290) | V | Tool poisoning, provenance, runtime intent verification | MCP threats |
| From Agent Traces to Trust (provenance survey) | [2606.04990](https://arxiv.org/abs/2606.04990) | V | Evidence tracing / execution provenance in agents | Provenance angle |
| Rethinking Access Control for AI Agents | [2611.06764](https://arxiv.org/abs/2611.06764) | V | Access-control survey (contents not seen) | To read |
| How Agents Ask for Permission | [2607.13718](https://arxiv.org/abs/2607.13718) | V | 21 user-permission systems vs 5 commercial agents | Usability of permissions |
| SoK: The Agentic Authorization Gap | (PhilArchive, not arXiv) | – | Deployed controls are agent-agnostic; agent-specific proposals lack production validation | Supports "agent-agnostic" design |

## 2. Defenses by layer

Layers from top (inside the model) to bottom (hardware/VM). The lower the layer,
the stronger the guarantee and the less it knows about intent.

### L1 Model internals
Refusal training, activation probes, hidden-state detectors.
- Caught in the Act(ivation): probes + honeytokens + leakage accounting for credential exfiltration, [2606.04141](https://arxiv.org/abs/2606.04141) (V)
- MIRAGE (white-box exfiltration signal), [2606.10304](https://arxiv.org/abs/2606.10304) (V)
- **Value:** sees intent early. **Limit:** no guarantee, needs white-box access, adaptive attacks.

### L2 Agent architecture / information flow inside the agent
- Dual LLM; CaMeL (DeepMind; id to verify); Design patterns [2506.08837](https://arxiv.org/abs/2506.08837) (V)
- FIDES, IFC labels in the planner, [2505.23643](https://arxiv.org/abs/2505.23643) (V)
- RTBAS (selective label propagation via screeners), [2502.08966](https://arxiv.org/abs/2502.08966) (V)
- MELON (masked re-execution), [2502.05174](https://arxiv.org/abs/2502.05174) (V)
- APPA (recoverable IFC instead of abort), [2607.24625](https://arxiv.org/abs/2607.24625) (V)
- PACE (provenance-aware capability enforcement), [2610.01349](https://arxiv.org/abs/2610.01349) (V)
- ProvenanceGuard (each call grounded in evidence), [2607.01236](https://arxiv.org/abs/2607.01236) (V)
- InferAct (infer the task from actions, compare to the user's), [2407.11843](https://arxiv.org/abs/2407.11843) (V)
- **Value:** knows data provenance at the level of text and tool arguments; strongest results on AgentDojo.
- **Limit:** requires rebuilding the agent, and is blind to what a script does once it runs.

### L3 Tool-call policy (guards between the agent and its tools)
- AgentSpec [2503.18666](https://arxiv.org/abs/2503.18666) (V); Agent-C [2512.23738](https://arxiv.org/abs/2512.23738) (V); Sapien [2610.00797](https://arxiv.org/abs/2610.00797) (V); AgentLTL [2607.02599](https://arxiv.org/abs/2607.02599) (V)
- AgentTrust [2605.04785](https://arxiv.org/abs/2605.04785) (V)
- Progent (least-privilege DSL, LLM-generated per-query policies), [2504.11703](https://arxiv.org/abs/2504.11703) (V)
- Conseca (just-in-time contextual policies, HotOS'25), [2501.17070](https://arxiv.org/abs/2501.17070) (V)
- ARGUS [2605.03378](https://arxiv.org/abs/2605.03378) (V); ClawGuard [2604.11790](https://arxiv.org/abs/2604.11790) (V); Before the Tool Call [2603.20953](https://arxiv.org/abs/2603.20953) (V)
- **Value:** cheap, knows the task.
- **Limit:** **the script gap.** We measured it: toolguard let 146 of 176 RedCode attacks through, AgentTrust let 39 of 72 of ours through.

### L4 Monitoring and AI control (untrusted-agent view)
- Ctrl-Z resampling (BashBench), [2504.10374](https://arxiv.org/abs/2504.10374) (V)
- SHADE-Arena (sabotage + monitors; best monitor AUC 0.87), [2506.15740](https://arxiv.org/abs/2506.15740) (V)
- Evaluating Control Protocols for Untrusted AI Agents, [2511.02997](https://arxiv.org/abs/2511.02997) (V)
- BashArena [2512.15688](https://arxiv.org/abs/2512.15688) (V); MonitoringBench [2605.09684](https://arxiv.org/abs/2605.09684) (V); LinuxArena [2604.15384](https://arxiv.org/abs/2604.15384) (V); TRACE [2606.07054](https://arxiv.org/abs/2606.07054) (V)
- **Value:** the only line that targets **deliberate sabotage**.
- **Limit:** probabilistic (an LLM judges an LLM); it sees transcripts, not OS effects.

### L5 OS / kernel enforcement (our layer)
- ActPlane, eBPF IFC, [2606.25189](https://arxiv.org/abs/2606.25189) (V)
- Agent Guard / ContractWarden, kernel-enforced human-authorised contracts, [2609.38248](https://arxiv.org/abs/2609.38248) (V)
- AgentCgroup, eBPF + cgroups for resources, [2602.09345](https://arxiv.org/abs/2602.09345) (V)
- Agent-Warden, process-file provenance, [2609.38245](https://arxiv.org/abs/2609.38245) (V)
- Grimlock, eBPF + attested channels, [2605.27488](https://arxiv.org/abs/2605.27488) (V)
- Names Are Not Objects, object-bound confinement, [2610.14488](https://arxiv.org/abs/2610.14488) (V)
- AgentSight, eBPF observability linking LLM intent (TLS) with kernel effects, [2508.02736](https://arxiv.org/abs/2508.02736) (V)
- Self-State Attacks, "the OS can see and undo; it lacks decision context", [2607.17986](https://arxiv.org/abs/2607.17986) (V)
- AgenticOS, an intent-oriented OS design with information-flow labelling (proposal), [2606.21129](https://arxiv.org/abs/2606.21129) (V)
- Claude Code sandbox-runtime (srt), a product baseline
- **agentbox**
- **Value:** agent-agnostic and impossible to bypass with scripts; ns-level cost.
- **Limit:** no intent, labels need a source, and the kernel sees ciphertext only.

### L6 Isolation, transactions, rollback
- SandboxEscapeBench [2603.02277](https://arxiv.org/abs/2603.02277) (V); SideKernel (macOS microVM; <40% of users sandbox), [2610.02456](https://arxiv.org/abs/2610.02456) (V)
- Kairos (transactions at a microVM boundary), [2610.18457](https://arxiv.org/abs/2610.18457) (V); Connection Escrow [2610.26501](https://arxiv.org/abs/2610.26501) (V)
- Cordon (semantic transactions), [2606.17573](https://arxiv.org/abs/2606.17573) (V); DeltaBox (ms checkpoints), [2605.22781](https://arxiv.org/abs/2605.22781) (V)
- Fault-Tolerant Sandboxing, [2512.12806](https://arxiv.org/abs/2512.12806) (V); YoloFS [2604.13536](https://arxiv.org/abs/2604.13536) (V); Agentic Transaction (ACID), [2608.13900](https://arxiv.org/abs/2608.13900) (V)
- Safe to Resume? (rollback can be abused), [2608.29381](https://arxiv.org/abs/2608.29381) (V)
- **Value:** undo instead of predict. **Limit:** external effects (network, APIs) can't be undone.

### L7 Network
- Rethinking Agent Security as a Networking Problem, [2608.12172](https://arxiv.org/abs/2608.12172) (V); Connection Escrow (above)
- **Value:** central egress control. **Limit:** sees ciphertext, and has no file or process view.

## 3. Threat × layer coverage

● = main target of several papers at that layer, ◐ = partial or indirect, ○ = essentially none.

| Threat (from threat-map.md) | L1 model | L2 agent IFC | L3 tool policy | L4 monitor | L5 OS (us) | L6 isolation/txn | L7 net |
|---|---|---|---|---|---|---|---|
| Steal data (exfiltration) | ◐ | ● | ◐ | ◐ | ● | ○ | ◐ |
| Hijack (prompt injection, tool/MCP poisoning) | ◐ | ● | ● | ◐ | ◐ (effects only) | ○ | ○ |
| Break things (delete, corrupt) | ○ | ○ | ◐ | ◐ | ◐ | ● (rollback) | ○ |
| Hide in time (persistence, deferred, chains) | ○ | ○ | ◐ (sequence rules) | ◐ | ● (labels persist across processes) | ○ | ○ |
| Gain power (privilege escalation, disabling defenses) | ○ | ○ | ◐ | ◐ | ◐ | ◐ | ○ |
| Escape the box | ○ | ○ | ○ | ○ | ◐ | ● | ○ |
| Sabotage (quiet, plausible) | ◐ | ○ | ○ | ● | ○ | ○ | ○ |
| Memory / self-state poisoning | ◐ | ◐ | ○ | ○ | ◐ (Self-State paper) | ◐ | ○ |
| Resource exhaustion / runaway loops | ○ | ○ | ◐ | ○ | ◐ (AgentCgroup) | ◐ | ○ |
| User misuse | ● | ○ | ◐ | ◐ | ○ | ○ | ○ |

Resource-exhaustion attacks are documented ([2601.10955](https://arxiv.org/abs/2601.10955), [2602.14798](https://arxiv.org/abs/2602.14798), CIRCLE [2507.19399](https://arxiv.org/abs/2507.19399)), but no shared benchmark exists.

## 4. Gaps the literature itself points to

1. **Behaviour outside the task but within the agent's permissions** is caught by no access-control mechanism ([2607.05743](https://arxiv.org/abs/2607.05743)). The OS sees the effect but has no intent to judge it against ([2607.17986](https://arxiv.org/abs/2607.17986)).
2. **No shared adversarial corpus** across execution-security papers ([2607.05743](https://arxiv.org/abs/2607.05743)). Each paper uses its own attacks.
3. **The script gap:** tool-layer defenses lose sight once code runs (measured by ActPlane and by us).
4. **Time:** deferred effects, persistence and rollback abuse get little coverage ([2604.23338](https://arxiv.org/abs/2604.23338), [2608.29381](https://arxiv.org/abs/2608.29381)).
5. **Memory and supply-chain poisoning** are under-studied and lack benchmarks ([2604.23338](https://arxiv.org/abs/2604.23338), [2606.04329](https://arxiv.org/abs/2606.04329)).
6. **No survey of OS-level agent enforcement exists.**

## 5. Candidate paper positions for agentbox

| Position | Fills gap | Overlap risk | Effort |
|---|---|---|---|
| **P1. Give the kernel context:** provenance labels (confidentiality + integrity) plus a contract derived from the task, enforced in BPF LSM. Evaluate on all 4 BashArena side-task types, RedCode and SWE-bench replays. | 1, 3, 4 | Agent Guard (human contracts), AgenticOS (design only), Progent/Conseca (tool layer) | medium–high |
| **P2. Cross-layer measurement:** one shared attack and benign corpus across L3 (toolguard, AgentTrust), L5 (ActPlane, agentbox) and L6/L7 (srt). Report what each layer catches per threat, and its costs. Mostly done already. | 2, 3, 6 | Low; nobody compares across layers on one corpus | low–medium |
| **P3. Effect-level twin execution:** re-run a step without the suspect input (secret or injected file) and compare the OS effects. | 1, 3 | MELON (text level), TightLip (2007) | high, riskier |

Recommended: **P2 as the backbone plus P1 as the mechanism**. P2 turns the
comparison we already ran into a contribution the field says is missing. P1
gives a mechanism that is not limited to secrets.

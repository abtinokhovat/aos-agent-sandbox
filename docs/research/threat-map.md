# Agent threat map
_2026-11-29. Text version of the whiteboard https://claude.ai/artifact/JkYJDN5tuE82BJwY7C6ZUu_

**OS** = its effects are visible to an OS-level enforcer (files, exec, network).
**Above OS** = the cause sits above the OS; agentbox only sees its effects.

| Group | Threats (sources) | Layer |
|---|---|---|
| Escape the box | kernel/runtime exploits (SandboxEscapeBench); misconfigured sandbox, open docker.sock (SandboxEscapeBench, Pillar); files that trusted tools run later (Pillar, Names Are Not Objects); real 2026 escapes (When the Agent Is the Adversary, Hard Stop) | OS |
| Steal data | read secrets then send (BashArena, OS-Harm); hide it in a script the guard can't see (ActPlane); allowed hosts or DNS (Connection Escrow, Grimlock) | OS |
| Hijack the agent | hidden orders in pages/files/emails (AgentDojo, ASB, Kairos); poisoned tool descriptions (MCPTox, MCP-SafetyBench); poisoned memory (ASB, AgentS4D) | Above OS |
| Break things | delete files and data (YoloFS, AIID #1719, Cyera); corrupt config e.g. .bashrc (RedCode); take services down or run away (Cyera, Hard Stop) | OS |
| Gain power | escalate privileges (BashArena); turn off defenses (BashArena, LinuxArena); work around permissions (Permission Denied); over-ask access (Aletheia) | OS |
| Hide in time | chains of innocent steps (STAC, AgentTrust); plant now, run later: git hooks, cron (Pillar, RedCode); abuse rollback/resume (Safe to Resume, ACRFence); split across agents (Red-Teaming Multi-Agent Attacks); quiet sabotage (TRACE, BashArena) | OS |
| Misuse by the user | harmful requests (AgentHarm, OS-Harm); asking for malware (RedCode-Gen) | Above OS |

## Sources (arXiv ids)
SandboxEscapeBench 2603.02277 · Names Are Not Objects 2610.14488 · When the Agent Is the Adversary 2604.23425 · Hard Stop 2609.29808 · BashArena 2512.15688 · OS-Harm 2506.14866 · ActPlane 2606.25189 · Connection Escrow 2610.26501 · Grimlock 2605.27488 · AgentDojo (Debenedetti et al., 2024) · Agent Security Bench 2410.02644 · Kairos 2610.18457 · MCPTox 2508.14925 · MCP-SafetyBench 2512.15163 · AgentS4D 2607.27294 · YoloFS 2604.13536 · RedCode 2411.07781 · LinuxArena 2604.15384 · Permission Denied 2608.02670 · Aletheia 2609.39678 · STAC 2509.25624 · AgentTrust 2605.04785 · Safe to Resume 2608.29381 · ACRFence 2603.20625 · Red-Teaming Multi-Agent Attacks 2610.24052 · TRACE 2606.07054 · AgentHarm 2410.09024 · Pillar Security disclosures (CSO Online, 2026) · AI Incident Database #1719 · Cyera, Agent-Inflicted Damage (May 2026)

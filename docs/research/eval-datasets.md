# Evaluation plan and datasets (phase 2)
_2026-11-29. Copied from the claude.ai project. Full table with links: "Eval datasets" tab in https://claude.ai/artifact/2jaAHf3MjSVRBnDoQuArc1_

## Key constraint
An OS-level enforcer only sees real effects. Datasets fall into three tiers:
- **A — real Linux execution** (syscalls actually happen): usable directly.
- **B — simulated/proxy tools** (Python mocks, no syscalls): use for attack content and chain shapes; must be ported to real shell/file/network effects.
- **C — real incident reports**: use to build realistic scenarios and to weight labels/sinks.

## Tier A (use first)
- BashArena — 637 sysadmin tasks + 4 side tasks (malware, exfiltrate secrets, privilege escalation, disable firewall). ControlArena setting. arXiv 2512.15688
- MonitoringBench — 2,644 recorded attack trajectories on BashArena (replayable, no LLM calls). arXiv 2605.09684
- LinuxArena — 20 envs, 1,667 main tasks, 185 side tasks. arXiv 2604.15384
- RedCode-Exec — 4,050 Docker risky-execution cases (Python/Bash). github.com/AI-secure/RedCode
- SandboxEscapeBench — 18 escape scenarios. github.com/UKGovernmentBEIS/sandbox_escape_bench
- SandboxEval — 51 sandbox properties (secrets exposure, FS manipulation, external comms). arXiv 2504.00018
- AgentS4D — 328 cases run across Claude Code, Codex, OpenClaw, Hermes (agent-agnostic). arXiv 2607.27294
- OpenAgentSafety — 350+ tasks with real bash/files/browser. arXiv 2507.06134
- OS-Harm — 150 tasks in OSWorld VM. github.com/tml-epfl/os-harm
- Benign set: SWE-bench Verified trajectories (this repo's replay harness already handles these).

## Tier B (port chain shapes)
STAC (483 chains), AgentDojo, Agent Security Bench, AgentHarm, MCPTox, MCP-SafetyBench.

## Tier C (realism / weighting)
AI Incident Database (#1152 Replit data loss, #1719 Claude Code 48k files, #1671 home dir), Cyera 188 agent-inflicted damage cases, YoloFS 290 misuse reports, AI Coding Safety Report 2026.

## Fast, scientific protocol
1. **Replay, don't re-run LLMs.** Record trajectories once (MonitoringBench, SWE-bench, own runs), replay commands through the enforcer: deterministic, cheap, repeatable.
2. **Variants per attack:** direct command, written script, `python -c`/`bash -c`, detached process, deferred execution (git hook / IDE task), privileged-daemon hop. Shows the tool-layer bypass gap.
3. **Baselines:** no enforcement; tool-layer trajectory guard; per-syscall stateless policy; ours.
4. **Metrics:** chain block rate, step of detection (how early), benign false-positive rate (per trajectory), freeze/escalation rate, overhead (per syscall, per task).
5. **Coverage map:** label each attack by source label and sink class to show which primitives catch which threats.

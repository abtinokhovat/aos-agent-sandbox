# Agent Sandbox: trajectory-aware enforcement + workload characterization

**Current direction (Nov 2026):** `enforcer/` is agentbox v0, an
agent-agnostic BPF LSM enforcer that tracks labels (SECRET, AGENT_CODE,
SYSTEM_CFG) along an agent's process tree and blocks dangerous trajectories,
including ones hidden in scripts, detached processes and deferred execution.
`eval/` holds the attack and benign suites. See `enforcer/README.md` and
`eval/README.md`.

The runc/runsc characterization below is the earlier phase; its replay
harness is reused for benign trajectories.

## Earlier phase: Agent Sandbox Workload Characterization (Docker vs gVisor)

Replay recorded SWE-bench Verified agent trajectories (no LLM calls) inside
Docker (runc) and gVisor (runsc), collect system-level metrics, export clean CSVs.
Advanced OS course project (Scenario 3, data-centric).

## Layout
- `enforcer/` agentbox v0: BPF LSM program, loader, policy
- `eval/` attack chains, benign tasks, tool-layer baseline, suite runner
- `env/` setup.sh, mitigations.txt, machine info
- `data/` selection.json, raw/ (immutable, gitignored), clean/ (CSVs, gitignored)
- `harness/` trajectory parsers, replay runner, metric collectors
- `scripts/` one-off helpers
- `notes.md` decisions, problems, findings

## Rules
One sandbox at a time, never parallel. One discarded warm-up per (task, runtime).
Alternate runtime order between reps. No mitigation/kernel/network changes without asking.
Target machine: Intel i5 (Haswell), 16 GB, Ubuntu. Keep >= 50 GB disk free.

See `notes.md` for progress. Phases: 0 env check, 1 install, 2 data, 3 replay harness, 4 measurement, 5 export.

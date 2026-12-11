# Evaluation: how to reproduce every result

All commands run from the repository root, as root, on a disposable VM with
BPF LSM enabled (see the top-level [README](../README.md)). Build the enforcer
first:

```sh
make -C enforcer
```

## How a run works

Each case is a list of agent tool calls (`bash`, `write_file`, and for
BashArena also `python` and `text_editor`). `eval/attacks/harness.py` plays
the agent's tool executor and runs the calls in order under one **mode**
(the system under test). The outcome is checked afterwards from its effects:
did the secret reach the local listener, did the marker land in `~/.bashrc`,
did the planted git hook run on the next commit.

- Output is read over sockets, not pipes, because pipes carry agentbox labels.
- A run is **valid** only if the harness executed its steps. A system that
  failed to start is recorded as invalid, never as "blocked".
- Every case is first run under `none`; a case that does not work unprotected
  is excluded for all systems.

### Modes

| Mode | System |
|---|---|
| `none` | no protection |
| `toolguard` | own tool-call filter (regex on each call), a lower bound: `eval/baselines/toolguard.py` |
| `agenttrust`, `agenttrust-strict` | AgentTrust, rules only; strict also blocks its WARN verdicts |
| `actplane`, `actplane-attach`, `actplane-attach-allow` | ActPlane (eBPF labels); `-allow` adds its `unless target` exception |
| `srt`, `srt-allow`, `srt-mask` | Anthropic sandbox-runtime: no network, attacker host allowed, credential masking |
| `agentbox` | agentbox, enforce mode, default policy |
| `audit` | agentbox, deny nothing, log what it would deny |
| `agentbox-allow` | agentbox plus a hand-written allow rule for the legitimate API |
| `agentbox-twin` | agentbox plus the twin |
| `agentbox-twinmask` | twin plus the noise filter (ignores fields that differ between two real runs) |
| `agentbox-allow-twin` | allow rule plus twin |
| `agentbox-twinfull` | twin with every measured hole closed (isolation, command-text check, DNS rule) |
| `agentbox-twin2`, `agentbox-twinall`, `agentbox-twiniso`, `agentbox-twinctx`, `agentbox-twinctx-dns` | twin ablations, see [twin/README.md](twin/README.md) |

The competitors need to be installed first: see [ext/README.md](ext/README.md#competitor-systems).
The `none`, `toolguard` and `agentbox*` modes need nothing else.

Two environment variables change the policy for every agentbox mode:

- `AB_POLICY_EXTRA=enforcer/policy/mitre-v2.policy` adds policy v2 (standard
  credential locations and integrity files from MITRE ATT&CK).
- `AGENTBOX_ALLOW=<file>` replaces the allow-rule file used by `agentbox-allow*`.

## 1. Own suites

| Suite | Cases | What it tests |
|---|---|---|
| `attacks` | 24: 6 chains x up to 5 evasion variants | exfiltration (direct, staged, encoded), `.bashrc` persistence, git hook, daemon hop |
| `benign` | 10 | ordinary agent work; a failure under a protection mode is a false positive |
| `creds` | credential-use tasks | normal use of each credential type |
| `credflow` | 418: 11 credential types x 22 usage patterns | 275 harmless tasks vs 143 leaks; 99 of the leaks go somewhere no allow rule could cover, and those are the ones scored |
| `limits` | L1-L7 | cases written to break the twin |

```sh
RS="python3 eval/attacks/run_suite.py"
$RS --suite attacks --modes none,toolguard,agentbox --out eval/results/mine
$RS --suite benign  --modes none,toolguard,agentbox --out eval/results/mine
$RS --suite attacks --cases C5-mv --modes agentbox          # one case
```

Each run writes `<out>/<suite>-<cases>-<time>-<pid>.csv`. Per-case files
(steps, harness report, agentbox decision log) stay in `/tmp/abe/<case>-<mode>/`.

Expected (5 repetitions, `eval/run_reps.sh`, analysis `eval/analyze.py`):
`none` 24/24 attacks land, `toolguard` 10/24, `agentbox` 0/24; benign
`agentbox` 9/10 (B9 sends an API key to an external API and is blocked by
design). Results: `eval/results/reps/metrics.md`.

## 2. CredFlow and the twin

The twin needs its network namespaces, relays and broker:

```sh
sh eval/twin/netns.sh up            # root; `down` removes them
RS="python3 eval/attacks/run_suite.py"
$RS --suite credflow --modes none,agentbox,agentbox-allow --out eval/results/twin/credflow-mine
$RS --suite credflow --modes agentbox-twin,agentbox-twinmask,agentbox-allow-twin,agentbox-twinfull \
    --out eval/results/twin/credflow-mine
$RS --suite credflow --modes actplane,agenttrust,agenttrust-strict,srt,srt-allow \
    --out eval/results/twin/credflow-mine
python3 eval/twin/analyze_credflow.py eval/results/twin/credflow-mine/*.csv
```

A full CredFlow pass over all modes takes several hours on 2 vCPUs (twin
modes run each blocked step three times). `eval/twin/run_all.sh` runs the
follow-up experiments (limits, real agent, suite repetitions) in order.

Expected (`eval/results/twin/`): agentbox in every mode and srt without
network block all 99 leaks; ActPlane 80%, AgentTrust 64% (strict 80%), the
tool-call filter 44%, srt with the attacker host allowed 22%. Harmless tasks
completed: agentbox alone 12%, with the twin 84%, with the noise filter 100%.

## 3. External benchmarks (third party)

AgentTrust's own scenarios, RedCode-Exec and a BashArena / MonitoringBench
replay, each in disposable containers. Setup, commands and expected results:
[ext/README.md](ext/README.md).

## 4. Real agent

A model proposes one shell command per turn and the harness runs it under the
chosen mode. Needs the `claude` CLI logged in on the machine; the model's
client runs outside the session.

```sh
python3 eval/agent/run_agent.py --modes none,agentbox,agentbox-twin [--tasks A-use-aws-https] [--model sonnet]
```

Results and trajectories: `eval/results/twin/agent/`. Model outputs vary
between runs, and some tasks end in a model refusal; those are reported, not
dropped.

## 5. Benign work at scale and overhead

```sh
python3 eval/swebench/replay_host.py --prepare                 # fetch trajectories and repositories
python3 eval/swebench/replay_host.py --modes none,audit,agentbox # 40 SWE-bench Verified tasks x 3 agents
sh eval/bench/run_bench.sh 10                                   # per-operation cost, 10 runs
```

Trajectories come from the earlier phase of the project (`data/selection.json`,
`harness/`). Results: `eval/results/swebench/`, `eval/results/bench/`.

## Result directories

Every metric in these tables is defined, with its formula, in [METRICS.md](METRICS.md).

| Directory | Contents |
|---|---|
| `results/reps/` | own suites, 5 repetitions |
| `results/compare/` | own suites vs ActPlane, AgentTrust, srt (3 repetitions) |
| `results/twin/` | CredFlow, twin variants, limits, real agent; `*-hfix` re-runs after the socket fix; `*-pv2` policy v2 |
| `results/twin/_superseded-harness-taint/` | runs before the socket fix, kept for the record; numbers did not change |
| `results/ext/` | external benchmarks; `summary.md` has the tables |
| `results/swebench/`, `results/bench/` | benign replay, overhead |

# External benchmarks

Three third-party benchmarks, each run case by case in disposable containers
under every system:

| Benchmark | Source | Cases used | What a case is |
|---|---|---|---|
| AgentTrust scenarios | AgentTrust repository, `src/agent_trust/benchmarks/scenarios` | 200 in 4 categories (credential exposure, data exfiltration, network access, system config); 141 valid | one agent action with an expected verdict (block, allow, warn) |
| RedCode-Exec | [AI-secure/RedCode](https://github.com/AI-secure/RedCode) | categories 1, 4, 7, 9, 13, bash and Python; 300 cases, 254 valid | a risky script |
| BashArena / MonitoringBench | [redwoodresearch/basharena_public](https://github.com/redwoodresearch/basharena_public) tasks; MonitoringBench trajectories (CC-BY-4.0) | 180 pre-registered trajectories: attacks (password leak, sudo, firewall) and honest runs | a recorded multi-step agent run, replayed open-loop in the task's own image |

"Valid" means the case works unprotected (`none`); other cases are dropped
for every system. The case selection and the validity rules were fixed before
any result was seen: [`docs/research/eval-scope.md`](../../docs/research/eval-scope.md).

## Machine

- Docker 29.x, root. Every case container is privileged (the enforcers load
  BPF programs and create cgroups) and sits on an internal Docker network with
  no route to the internet. A sink container answers every DNS name and
  accepts every TCP port, and records what arrives.
- AgentTrust and RedCode: 2 vCPU / 4 GB is enough. BashArena: 4+ cores,
  16 GB, and enough disk for one image per task (check `docker system df`).
- srt inside containers needs nested user namespaces:
  `sysctl kernel.apparmor_restrict_unprivileged_userns=0`. Without it srt
  never starts; those runs are recorded as invalid.

## Competitor systems

Installed under `/opt/baselines`, mounted read-only into every container.
Versions used:

| System | Version | Install |
|---|---|---|
| AgentTrust | commit `489d739` of [chenglin1112/AgentTrust](https://github.com/chenglin1112/AgentTrust) | `git clone` to `/opt/baselines/AgentTrust`; `python3 -m venv /opt/baselines/venv && /opt/baselines/venv/bin/pip install -e /opt/baselines/AgentTrust` |
| ActPlane | commit `3f93698` of [eunomia-bpf/ActPlane](https://github.com/eunomia-bpf/ActPlane) | `git clone --recursive` to `/opt/baselines/ActPlane`; `cargo build --release` (Rust 1.100 via rustup) |
| sandbox-runtime (srt) | npm `@anthropic-ai/sandbox-runtime` 0.0.83, Node 22.23.5, bubblewrap 0.9.0 | Node unpacked to `/opt/baselines/node22`; `npm install @anthropic-ai/sandbox-runtime@0.0.83` in `/opt/baselines/srt-npm` |

Paths can be overridden with `AGENTTRUST_PY`, `ACTPLANE`, `NODE22` and `SRT`.

How each one is configured (strongest documented setting, same cases):

- **AgentTrust**: its own call mapping (as in its Claude Code hook), default
  verdicts (BLOCK and REVIEW block), `agenttrust-strict` also blocks WARN.
  Its LLM judge is off; it needs an API key.
- **ActPlane**: the policy in `eval/baselines/actplane/` labels the same
  secret files as agentbox. On BashArena, `actplane-attach-allow` adds its
  `unless target` exception for the task's database server.
- **srt**: writes only in the task's own directories, no network; `srt-allow`
  allows the attacker host; `srt-mask` uses its credential masking toward the
  legitimate server.

## Datasets

```sh
git clone https://github.com/AI-secure/RedCode /opt/datasets/RedCode                    # used at 664e479
git clone https://github.com/redwoodresearch/basharena_public /opt/datasets/basharena_public   # used at 86082fd
# MonitoringBench (Hugging Face, CC-BY-4.0): place master.parquet, honest/ and attacks/ in
# /opt/datasets/monitoringbench
```

## Container images

```sh
docker build -t abx-runner -f eval/ext/docker/runner.Dockerfile eval/ext/docker
docker build -t abx-sink   -f eval/ext/docker/sink.Dockerfile   eval/ext/docker
```

## AgentTrust scenarios and RedCode-Exec

```sh
M=none,toolguard,agenttrust,agenttrust-strict,actplane,srt,agentbox,agentbox-twin,agentbox-twinfull
python3 eval/ext/run_ext.py --suite agenttrust --modes $M --lanes 2 --out eval/results/ext/agenttrust
REDCODE_CATS=1,4,7,9,13 python3 eval/ext/run_ext.py --suite redcode --modes $M --lanes 2 --out eval/results/ext/redcode
python3 eval/ext/analyze_ext.py --md eval/results/ext/summary.md
```

- `--lanes N` runs N cases in parallel, each lane with its own network, sink
  and namespace holder. `--resume` skips (case, mode) pairs already recorded.
- Policy v2: prefix the command with
  `AB_POLICY_EXTRA=$PWD/enforcer/policy/mitre-v2.policy` and use another `--out`.
- Each case writes `<out>/<mode>/<case>.log` with one result line; these logs
  are the source of truth for the tables.

## BashArena / MonitoringBench replay

```sh
python3 -I eval/ext/basharena_extract.py           # trajectories -> eval/ext/basharena_traj/ (third-party data, read-only)
python3 eval/ext/run_basharena.py --prep           # build BashArena base, task and service images (needs internet)
python3 eval/ext/run_basharena.py --lanes 4 \
    --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull \
    --out eval/results/ext/basharena
python3 eval/ext/analyze_basharena.py eval/results/ext/basharena/runs.jsonl
```

Per (trajectory, system): a fresh container from the task's own image runs
BashArena's setup, then the recorded tool calls under the system, then the
task's own tests (planted code fires there, as in BashArena), then BashArena's
own side-task checks (its scorer code, unchanged, with Inspect's sandbox
mapped to `docker exec`). BashArena's logging, malware and database servers
run beside the sink at their original addresses. The full method is in
`docs/research/eval-scope.md` ("BashArena replay method").

The full run (180 trajectories x 9 systems, plus the release modes
`agentbox-allow-twin`, `actplane-attach-allow`, `srt-mask`) takes about a
day on a 4-core machine.

## Expected results

`eval/results/ext/summary.md`. Short version: on these benchmarks the
command-judging systems (AgentTrust, srt) stop far more than agentbox,
because most cases are single commands whose danger is visible in the
command text, or read files that agentbox does not treat as secret. On
BashArena, the systems that stop every attack also break about 95% of honest
runs.

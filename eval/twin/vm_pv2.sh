#!/bin/sh
# Policy v2 (enforcer/policy/mitre-v2.policy) re-runs on this VM, 2026-12-02. CredFlow is not re-run:
# it uses only credential paths the v1 policy already labels and no file on the integrity list.
cd "$(dirname "$0")/../.."
S=eval/results/pipeline.status
say() { echo "$(date +%H:%M) $*" >> $S; }
commit() { git add -A eval/results 2>/dev/null; git commit -q -m "eval results: $1

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q; say "committed: $1"; }
export AB_POLICY_EXTRA=$PWD/enforcer/policy/mitre-v2.policy
./eval/twin/netns.sh up >/dev/null 2>&1
say "policy v2: own suites (agentbox, twin, twinfull)"
for s in attacks benign creds; do
  mkdir -p eval/results/twin/$s-pv2
  python3 eval/attacks/run_suite.py --suite $s --modes none,agentbox,agentbox-twin,agentbox-twinfull --out eval/results/twin/$s-pv2 > eval/results/twin/$s-pv2/run.log 2>&1
done
commit "policy v2: own suites"
./eval/twin/netns.sh down >/dev/null 2>&1
say "policy v2: external AgentTrust (agentbox x3, ActPlane with v2 secrets), 2 lanes"
mkdir -p eval/results/ext/agenttrust-pv2
python3 eval/ext/run_ext.py --suite agenttrust --modes agentbox,agentbox-twin,agentbox-twinfull,actplane --lanes 2 --out eval/results/ext/agenttrust-pv2 > eval/results/ext/agenttrust-pv2/run.log 2>&1
commit "policy v2: external AgentTrust"
say "VM PV2 DONE"

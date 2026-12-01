#!/bin/sh
# Remaining experiments after the VM restart of 2026-12-01. Steps 1-3 of run_all.sh are done and committed.
#   sh eval/twin/run_rest.sh            (as root, from the repo; brings the twin network up itself)
set -x
cd "$(dirname "$0")/../.."
R=eval/results/twin
RS="python3 eval/attacks/run_suite.py"
commit() { git add -A $R eval/results/swebench notes.md 2>/dev/null; git commit -q -m "eval/twin results: $1

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q; }

cat /sys/kernel/security/lsm | grep -q bpf || { echo "BPF LSM not active"; exit 1; }
./eval/twin/netns.sh down >/dev/null 2>&1; ./eval/twin/netns.sh up || exit 1

# 1. srt baseline (sysctl approved by the user for srt runs only; restored right after, also on exit)
OLD=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
trap 'sysctl -w kernel.apparmor_restrict_unprivileged_userns=$OLD' EXIT INT TERM
sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
echo "$(date -Is) sysctl apparmor_restrict_unprivileged_userns $OLD -> 0 for srt" >> notes.md
for s in attacks benign creds credflow; do
  mkdir -p $R/srt/$s
  $RS --suite $s --modes srt,srt-allow --out $R/srt/$s
done
sysctl -w kernel.apparmor_restrict_unprivileged_userns=$OLD
echo "$(date -Is) sysctl apparmor_restrict_unprivileged_userns restored to $OLD" >> notes.md
commit "srt baseline"

# 2. fair re-runs on CredFlow: ActPlane with all 11 credential types labelled; AgentTrust (published code)
mkdir -p $R/credflow-baselines
$RS --suite credflow --modes actplane,agenttrust,agenttrust-strict --out $R/credflow-baselines
commit "credflow: actplane (fixed policy) and agenttrust"

# 3. CredFlow twin modes with the fixed harness (socket capture, base64 fakes)
mkdir -p $R/credflow-v2
$RS --suite credflow --modes agentbox-twin,agentbox-twinmask,agentbox-twin2,agentbox-twinall,agentbox-allow-twin,agentbox-twinfull --out $R/credflow-v2
commit "credflow v2"

# 4. fast-path overhead and correctness on real SWE-bench trajectories
AB_TWIN_LOGWAIT=0.05 python3 eval/swebench/replay_host.py --modes none,agentbox,twin > $R/swebench-twin.log 2>&1
commit "swebench twin overhead"

# 5. real-agent allow-twin runs that never started (API_IP fix)
python3 eval/agent/run_agent.py --modes agentbox-allow-twin --tasks B-api >> $R/agent-run.log 2>&1
commit "real agent allow-twin"
echo ALL DONE

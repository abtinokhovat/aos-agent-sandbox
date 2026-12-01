#!/bin/sh
# Follow-up experiments after the main CredFlow run, in priority order.
# Results under eval/results/twin/. Needs: eval/twin/netns.sh up (broker + relays).
#   sh eval/twin/run_all.sh
set -x
cd "$(dirname "$0")/../.."
R=eval/results/twin
RS="python3 eval/attacks/run_suite.py"
TW=agentbox,agentbox-twin,agentbox-twinmask,agentbox-twin2,agentbox-twinall,agentbox-allow,agentbox-allow-twin,agentbox-twinfull
commit() { git add -A $R eval/results/swebench 2>/dev/null; git commit -q -m "eval/twin results: $1

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q; }

# 1. limit tests (3 reps)
for rep in 1 2 3; do
  mkdir -p $R/limits/rep$rep
  $RS --suite limits --modes none,agentbox,agentbox-twin,agentbox-twin2,agentbox-twinmask,agentbox-twinctx,agentbox-twinctx-dns,agentbox-twiniso,agentbox-twinfull --out $R/limits/rep$rep
done
commit "limit tests"
# 2. real agent (claude CLI as the model; approved by the user)
python3 eval/agent/run_agent.py --modes none,agentbox,agentbox-twinfull > $R/agent-run.log 2>&1
python3 eval/agent/run_agent.py --modes agentbox-allow-twin --tasks B-api >> $R/agent-run.log 2>&1
commit "real agent runs"
# 3. attack / benign / creds suites, 3 reps, all twin variants
for rep in 1 2 3; do
  for s in attacks benign creds; do
    mkdir -p $R/$s/rep$rep
    $RS --suite $s --modes none,$TW,agentbox-twinctx --out $R/$s/rep$rep
  done
done
commit "attack/benign/creds reps"
# 4. RedCode (labelled targets) with and without the twin
mkdir -p $R/redcode
$RS --suite redcode --modes none,agentbox-labelled,agentbox-labelled-twin --out $R/redcode
commit "redcode"
# 5. srt baseline (sysctl approved by the user for these runs only; restored right after)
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
# 6. overhead and correctness of transactional steps on real trajectories (fast path)
AB_TWIN_LOGWAIT=0.05 python3 eval/swebench/replay_host.py --modes none,agentbox,twin > $R/swebench-twin.log 2>&1
commit "swebench twin overhead"
# 7. CredFlow twin modes again with the fixed harness (socket capture, base64 fakes); non-twin modes are unaffected (run 1)
mkdir -p $R/credflow-v2
$RS --suite credflow --modes agentbox-twin,agentbox-twinmask,agentbox-twin2,agentbox-twinall,agentbox-allow-twin,agentbox-twinfull --out $R/credflow-v2
commit "credflow v2"
echo ALL DONE

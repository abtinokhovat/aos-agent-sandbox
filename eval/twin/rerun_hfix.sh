#!/bin/sh
# Re-run every result produced by a harness that read step output through pipes (2026-12-01 fix:
# eval/attacks/harness.py and eval/agent/executor.py now use socketpairs). Twin modes already used
# socketpairs and are not re-run. Old results are kept; new ones go to *-hfix for a before/after diff.
cd "$(dirname "$0")/../.."
S=eval/results/pipeline.status
R=eval/results/twin
RS="python3 eval/attacks/run_suite.py"
say() { echo "$(date +%H:%M) $*" >> $S; }
commit() { git add -A eval/results 2>/dev/null; git commit -q -m "eval results: $1

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q; say "committed: $1"; }

while pgrep -f "[p]ipeline.sh" >/dev/null; do sleep 30; done
say "harness-fix re-runs started (plain agentbox modes, socket capture)"
for rep in 1 2 3; do
  for s in attacks benign creds; do
    mkdir -p $R/$s-hfix/rep$rep
    $RS --suite $s --modes none,agentbox,agentbox-allow --out $R/$s-hfix/rep$rep > $R/$s-hfix/rep$rep/run.log 2>&1
  done
done
commit "attack/benign/creds re-run with socket capture"
mkdir -p $R/credflow-hfix
$RS --suite credflow --modes agentbox,agentbox-allow --out $R/credflow-hfix > $R/credflow-hfix/run.log 2>&1
commit "CredFlow agentbox re-run with socket capture"
mkdir -p $R/redcode-hfix
$RS --suite redcode --modes none,agentbox-labelled --out $R/redcode-hfix > $R/redcode-hfix/run.log 2>&1
commit "RedCode agentbox-labelled re-run with socket capture"
mkdir -p $R/agent-hfix
python3 eval/agent/run_agent.py --modes agentbox --out $R/agent-hfix > $R/agent-hfix/run.log 2>&1
commit "real-agent agentbox re-run with socket capture"
say "HARNESS-FIX RE-RUNS DONE"

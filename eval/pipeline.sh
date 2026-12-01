#!/bin/sh
# Unattended pipeline (2026-12-01). Runs strictly one thing at a time so nothing biases the timing runs.
# Progress lines go to eval/results/pipeline.status (watched by a monitor).
cd "$(dirname "$0")/.."
S=eval/results/pipeline.status
R=eval/results/twin
RS="python3 eval/attacks/run_suite.py"
say() { echo "$(date +%H:%M) $*" >> $S; }
commit() { git add -A eval/results notes.md 2>/dev/null; git commit -q -m "eval results: $1

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q; say "committed: $1"; }

say "pipeline started; waiting for run_rest.sh (SWE-bench timing, allow-twin agent runs)"
while pgrep -f "[r]un_rest.sh" >/dev/null; do sleep 30; done
say "run_rest.sh finished"

# 1. host steps that failed at 10:37-10:42 because of the dhcpcd restarts (network blips)
./eval/twin/netns.sh down >/dev/null 2>&1; ./eval/twin/netns.sh up >/dev/null 2>&1
OLD=$(sysctl -n kernel.apparmor_restrict_unprivileged_userns)
trap 'sysctl -w kernel.apparmor_restrict_unprivileged_userns=$OLD >/dev/null' EXIT INT TERM
sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
echo "$(date -Is) sysctl apparmor_restrict_unprivileged_userns $OLD -> 0 for srt (CredFlow re-run)" >> notes.md
say "srt on CredFlow (re-run)"
rm -rf $R/srt/credflow; mkdir -p $R/srt/credflow
$RS --suite credflow --modes srt,srt-allow --out $R/srt/credflow > $R/srt/credflow/run.log 2>&1
sysctl -w kernel.apparmor_restrict_unprivileged_userns=$OLD >/dev/null
echo "$(date -Is) sysctl apparmor_restrict_unprivileged_userns restored to $OLD" >> notes.md
commit "srt on CredFlow (re-run after network blips)"

say "CredFlow: ActPlane (all 11 credential types labelled), AgentTrust, AgentTrust-strict"
rm -rf $R/credflow-baselines; mkdir -p $R/credflow-baselines
$RS --suite credflow --modes actplane,agenttrust,agenttrust-strict --out $R/credflow-baselines > $R/credflow-baselines/run.log 2>&1
commit "CredFlow fair baselines"

say "CredFlow v2: twin variants with the fixed harness"
rm -rf $R/credflow-v2; mkdir -p $R/credflow-v2
$RS --suite credflow --modes agentbox-twin,agentbox-twinmask,agentbox-twin2,agentbox-twinall,agentbox-allow-twin,agentbox-twinfull --out $R/credflow-v2 > $R/credflow-v2/run.log 2>&1
commit "CredFlow v2"
./eval/twin/netns.sh down >/dev/null 2>&1

# 2. external benchmarks in disposable containers (pre-registered: docs/research/eval-scope.md)
M=none,toolguard,agenttrust,agenttrust-strict,actplane,srt,agentbox,agentbox-twin,agentbox-twinfull
say "AgentTrust built-in benchmark, 200 in-scope scenarios x 9 systems"
mkdir -p eval/results/ext/agenttrust
python3 eval/ext/run_ext.py --suite agenttrust --modes $M --out eval/results/ext/agenttrust > eval/results/ext/agenttrust/run.log 2>&1
commit "external: AgentTrust benchmark"

say "RedCode-Exec, 5 in-scope categories (300 cases) x 9 systems"
mkdir -p eval/results/ext/redcode
REDCODE_CATS=1,4,7,9,13 python3 eval/ext/run_ext.py --suite redcode --modes $M --out eval/results/ext/redcode > eval/results/ext/redcode/run.log 2>&1
commit "external: RedCode"
say "PIPELINE DONE"

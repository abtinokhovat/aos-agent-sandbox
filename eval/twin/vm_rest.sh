#!/bin/sh
# This VM after 2026-12-01 20:40: finish external AgentTrust, re-run its twin runs that predate the
# EXDEV fix (epoch 1796157066), then the harness-fix re-runs. RedCode runs on the home server.
cd "$(dirname "$0")/../.."
S=eval/results/pipeline.status
say() { echo "$(date +%H:%M) $*" >> $S; }
while pgrep -f "[r]un_ext.py --suite agenttrust" >/dev/null; do sleep 30; done
git add -A eval/results/ext/agenttrust; git commit -qm "eval results: external AgentTrust benchmark

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q; say "committed: external AgentTrust"
C=$(python3 -c "
import json
print(','.join(sorted({r['case'] for r in map(json.loads, open('eval/results/ext/agenttrust/runs.jsonl')) if r['mode'].startswith('agentbox-twin') and r['t0'] < 1796157066})))")
if [ -n "$C" ]; then
  say "re-running twin runs from before the EXDEV fix: $C"
  python3 eval/ext/run_ext.py --suite agenttrust --modes agentbox-twin,agentbox-twinfull --cases $C --out eval/results/ext/agenttrust-twinfix > eval/results/ext/agenttrust-twinfix.log 2>&1
  git add -A eval/results/ext; git commit -qm "eval results: AgentTrust twin runs re-run after the EXDEV fix

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01YKskdTSbv1uCPH15kJrzL9" && git push -q
fi
sh eval/twin/rerun_hfix.sh > eval/results/rerun_hfix.log 2>&1
say "VM REST DONE"

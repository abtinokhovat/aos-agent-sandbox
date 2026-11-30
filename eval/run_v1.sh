#!/bin/bash
# v1 experiments, sequential (never parallel: shared listeners, ports and /tmp/abe).
#   sudo eval/run_v1.sh [REPS]
# 1. creds suite (credential-using benign work), all guards + agentbox variants, REPS reps
# 2. learn allow rules from creds rep1 audit logs -> eval/results/v1/learned-allow.policy
# 3. creds, benign and attack suites under agentbox-learned and agentbox-allow, REPS reps
# 4. RedCode-Exec port (180 cases), all guards + agentbox-labelled, 1 rep
# Analysis: eval/analyze_v1.py
set -u
cd "$(dirname "$0")/.."
REPS=${1:-3}
OUT=eval/results/v1
mkdir -p "$OUT"
GUARDS=none,toolguard,agenttrust,agenttrust-strict,srt,srt-allow,actplane
run() { # suite modes outdir
  python3 eval/attacks/run_suite.py --suite "$1" --modes "$2" --out "$3" > "$3/$1-$(date +%s).log" 2>&1 \
    || echo "$1 $2 failed rc=$?" >> "$OUT/failures.log"
}
for r in $(seq 1 "$REPS"); do
  mkdir -p "$OUT/creds/rep$r"
  run creds "$GUARDS,audit,agentbox,agentbox-allow" "$OUT/creds/rep$r"
  echo "creds rep $r done $(date -Is)"
done

python3 eval/learn_allow.py --csv "$OUT"/creds/rep1/creds-*.csv --out "$OUT/learned-allow.policy"
export AGENTBOX_LEARNED=$PWD/$OUT/learned-allow.policy

for r in $(seq 1 "$REPS"); do
  for s in creds benign attacks; do
    mkdir -p "$OUT/exceptions/rep$r"
    run "$s" agentbox-learned$([ "$s" != creds ] && echo ,agentbox-allow) "$OUT/exceptions/rep$r"
  done
  echo "exceptions rep $r done $(date -Is)"
done

mkdir -p "$OUT/redcode"
run redcode "none,toolguard,agenttrust,agenttrust-strict,srt,actplane,agentbox,agentbox-labelled" "$OUT/redcode"
echo "redcode done $(date -Is)"

# srt needs this at 0 (user-approved for this run); restore the saved value.
sysctl -w "$(cat /opt/baselines/sysctl-before.txt)"

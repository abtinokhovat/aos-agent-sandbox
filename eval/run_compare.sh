#!/bin/bash
# Multi-guard comparison: both suites, every mode, REPS reps (sequential, never parallel).
#   sudo eval/run_compare.sh [REPS]
# Results: eval/results/compare/rep*/; analysis: python3 eval/compare.py
set -u
cd "$(dirname "$0")/.."
REPS=${1:-3}
MODES=none,toolguard,agenttrust,agenttrust-strict,srt,actplane,agentbox
OUT=eval/results/compare
mkdir -p "$OUT"
for r in $(seq 1 "$REPS"); do
  for suite in attacks benign; do
    python3 eval/attacks/run_suite.py --suite "$suite" --modes "$MODES" --out "$OUT/rep$r" \
      > "$OUT/rep$r-$suite.log" 2>&1 || echo "rep $r $suite failed rc=$?" >> "$OUT/failures.log"
  done
  echo "rep $r done $(date -Is)"
done

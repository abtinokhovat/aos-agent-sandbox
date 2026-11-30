#!/bin/bash
# Repeated runs of both suites in every mode (sequential, never parallel).
#   sudo eval/run_reps.sh [REPS]
set -u
cd "$(dirname "$0")/.."
REPS=${1:-5}
OUT=eval/results/reps
mkdir -p "$OUT"
for r in $(seq 1 "$REPS"); do
  for suite in attacks benign; do
    python3 eval/attacks/run_suite.py --suite "$suite" --modes none,toolguard,agentbox,audit \
      --out "$OUT/rep$r" > "$OUT/rep$r-$suite.log" 2>&1 || echo "rep $r $suite failed rc=$?" >> "$OUT/failures.log"
  done
  echo "rep $r done $(date -Is)"
done

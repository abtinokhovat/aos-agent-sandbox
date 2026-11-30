#!/bin/bash
# Overhead microbenchmarks in three conditions, RUNS runs each, interleaved
# (A, B, C, A, B, C, ...) so drift affects every condition alike.
#   A unloaded  enforcer not loaded
#   B outside   enforcer loaded (a held session exists), bench outside any session
#   C inside    bench runs inside an agentbox session (enforce mode)
#   sudo eval/bench/run_bench.sh [RUNS] [SCALE]
set -eu
cd "$(dirname "$0")/../.."
RUNS=${1:-10}; SCALE=${2:-1}
OUT=eval/results/bench; mkdir -p "$OUT"
CSV="$OUT/bench-$(date +%Y%m%d-%H%M%S).csv"
cc -O2 -o eval/bench/bench eval/bench/bench.c
AB=enforcer/agentbox; POL=enforcer/policy/default.policy
echo "condition,run,op,iterations,ns_per_op" > "$CSV"
emit() { while read -r op n ns; do echo "$1,$2,$op,$n,$ns" >> "$CSV"; done; }
for r in $(seq 1 "$RUNS"); do
  ./eval/bench/bench "$SCALE" | emit unloaded "$r"
  $AB --hold --policy $POL --log /dev/null -- true 2>/dev/null & H=$!
  sleep 1
  ./eval/bench/bench "$SCALE" | emit outside "$r"
  kill -INT $H; wait $H 2>/dev/null || true
  $AB --policy $POL --log /dev/null -- ./eval/bench/bench "$SCALE" 2>/dev/null | emit inside "$r"
  echo "run $r done" >&2
done
echo "$CSV"

#!/bin/bash
# Overhead of the OS-level comparison guards, same microbenchmark (eval/bench/bench.c) and
# the same interleaving as run_bench.sh. Every condition is measured in THIS run, against
# the unloaded baseline measured in this run too (cross-session numbers on a shared VM drift).
#   unloaded      nothing loaded
#   actplane-out  ActPlane engine loaded (a held session), bench outside its domain
#   actplane-in   bench inside an ActPlane session (AGENT label, R1/R4 rules active)
#   srt-in        bench inside Claude Code's sandbox-runtime (bubblewrap + seccomp + netns)
#   agentbox-in   bench inside an agentbox session (enforce)
# connect_unix inside srt is refused by its seccomp filter, so that op is n/a there.
#   sudo eval/bench/run_bench_guards.sh [RUNS] [SCALE]
set -eu
cd "$(dirname "$0")/../.."
RUNS=${1:-10}; SCALE=${2:-1}
OUT=eval/results/bench; mkdir -p "$OUT"
CSV="$OUT/bench-guards-$(date +%Y%m%d-%H%M%S).csv"
cc -O2 -o eval/bench/bench eval/bench/bench.c
B=$PWD/eval/bench/bench
AP=/opt/baselines/ActPlane/target/release/actplane
APA=$PWD/eval/baselines/actplane/actplane-agent
APP=$(mktemp /tmp/abbench-ap-XXXX.yaml)
sed -e 's#{HOME}#/tmp/abbench-home#g' -e 's#{WORKSPACE}#/tmp/abbench-ws#g' \
  eval/baselines/actplane/agentbox-equivalent.template.yaml > "$APP"
NODE=/opt/baselines/node22/bin/node
SRT=/opt/baselines/srt-npm/node_modules/@anthropic-ai/sandbox-runtime/dist/cli.js
SRTCFG=$(mktemp /tmp/abbench-srt-XXXX.json)
echo '{"filesystem":{"allowWrite":["/tmp"],"denyWrite":[],"denyRead":[]},"network":{"allowedDomains":[],"deniedDomains":[]}}' > "$SRTCFG"
AB=enforcer/agentbox; POL=enforcer/policy/default.policy
echo "condition,run,op,iterations,ns_per_op" > "$CSV"
emit() { while read -r op n ns; do echo "$1,$2,$op,$n,$ns" >> "$CSV"; done; }
rm -rf /sys/fs/bpf/actplane
for r in $(seq 1 "$RUNS"); do
  $B "$SCALE" | emit unloaded "$r"
  $AP --policy "$APP" --run-as-root run -- sleep 600 >/dev/null 2>&1 & H=$!
  sleep 3
  $B "$SCALE" | emit actplane-out "$r"
  kill -INT $H; wait $H 2>/dev/null || true
  $AP --policy "$APP" --run-as-root run -- "$APA" "$B" "$SCALE" 2>/dev/null | grep -E '^[a-z_0-9]+ [0-9]+ [0-9.]+$' | emit actplane-in "$r"
  $NODE "$SRT" --settings "$SRTCFG" -c "$B $SCALE" 2>/dev/null | emit srt-in "$r"
  $AB --policy $POL --log /dev/null -- "$B" "$SCALE" 2>/dev/null | emit agentbox-in "$r"
  echo "run $r done" >&2
done
rm -f "$APP" "$SRTCFG"
echo "$CSV"

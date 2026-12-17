#!/bin/bash
# Run the external benchmarks (AgentTrust, RedCode-Exec, BashArena) in the agentbox-ostwin mode only,
# after the main eval/ostwin/run.sh has finished, so the two never share the CPU and timings stay fair.
# The other systems' results for these suites are already in eval/results/ext/ (same cases, same images).
#
#   sudo eval/ostwin/run_ext_after.sh [PID_TO_WAIT_FOR]     (writes eval/results/ostwin-ext/<stamp>/)
set -u
cd "$(dirname "$0")/../.."
WAIT_PID=${1:-}
OUT=eval/results/ostwin-ext/$(date +%Y%m%d-%H%M)
mkdir -p "$OUT"
ST=$OUT/status
say() { echo "$(date +%T) $*" >> "$ST"; }
MODE=${MODES:-agentbox-ostwin}

if [ -n "$WAIT_PID" ]; then
  say "waiting for pid $WAIT_PID (main ostwin run)"
  while kill -0 "$WAIT_PID" 2>/dev/null; do sleep 30; done
fi

if [ ! -d eval/ext/basharena_traj ]; then
  if [ -d /root/aos-agent-sandbox/eval/ext/basharena_traj ]; then
    cp -r /root/aos-agent-sandbox/eval/ext/basharena_traj eval/ext/
  else
    python3 -I eval/ext/basharena_extract.py
  fi
  [ -d eval/ext/basharena_traj ] || say "WARN: no BashArena trajectories, BashArena will be skipped"
fi

say "agenttrust (200 cases)"
python3 eval/ext/run_ext.py --suite agenttrust --modes "$MODE" --out "$OUT/agenttrust" > "$OUT/agenttrust.log" 2>&1 \
  || say "FAILED: agenttrust rc=$?"
say "redcode (300 cases)"
REDCODE_CATS=1,4,7,9,13 python3 eval/ext/run_ext.py --suite redcode --modes "$MODE" --out "$OUT/redcode" \
  > "$OUT/redcode.log" 2>&1 || say "FAILED: redcode rc=$?"
if [ -d eval/ext/basharena_traj ]; then
  say "basharena"
  python3 eval/ext/run_basharena.py --modes "$MODE" --lanes "${BA_LANES:-2}" --out "$OUT/basharena" \
    > "$OUT/basharena.log" 2>&1 || say "FAILED: basharena rc=$?"
fi
say "DONE: $OUT"

#!/bin/bash
# Run the external benchmarks (AgentTrust, RedCode-Exec, BashArena) in the agentbox-ostwin mode only,
# after the main eval/ostwin/run.sh has finished, so the two never share the CPU and timings stay fair.
# The other systems' results for these suites are already in eval/results/ext/ (same cases, same images).
#
#   sudo eval/ostwin/run_ext_after.sh [PID_TO_WAIT_FOR|-] [SUITES]   (writes eval/results/ostwin-ext/<stamp>/)
#   SUITES: comma list of agenttrust,redcode,basharena (default all three)
#   BashArena uses policy v2 and skips the replay-broken trajectory, as the Dec BashArena runs did
#   (eval/ext/home-scripts/home_*.sh); BA_POLICY_EXTRA=none turns v2 off, BA_SKIP overrides the skip list.
set -u
unset SUDO_UID SUDO_GID SUDO_USER  # agentbox would run the commands as the sudo user (see run.sh)
cd "$(dirname "$0")/../.."
WAIT_PID=${1:-}
[ "$WAIT_PID" = "-" ] && WAIT_PID=""
SUITES=",${2:-agenttrust,redcode,basharena},"
want() { case "$SUITES" in *",$1,"*) return 0;; esac; return 1; }
WAIT_STATUS=$(ls -dt eval/results/ostwin/*/ 2>/dev/null | head -1)status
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

if [ -f "$WAIT_STATUS" ] && grep -q "FAILED: smoke" "$WAIT_STATUS"; then
  say "main run failed its smoke check; not starting"; exit 1
fi
# the BashArena containers run the static build (enforcer/static), which only run_basharena.py --prep makes
make -s -C enforcer static > "$OUT/static-build.log" 2>&1 || say "FAILED: make -C enforcer static (BashArena will be invalid)"

if want agenttrust; then
say "agenttrust (200 cases)"
python3 eval/ext/run_ext.py --suite agenttrust --modes "$MODE" --out "$OUT/agenttrust" > "$OUT/agenttrust.log" 2>&1 \
  || say "FAILED: agenttrust rc=$?"
fi
if want redcode; then
say "redcode (300 cases)"
REDCODE_CATS=1,4,7,9,13 python3 eval/ext/run_ext.py --suite redcode --modes "$MODE" --out "$OUT/redcode" \
  > "$OUT/redcode.log" 2>&1 || say "FAILED: redcode rc=$?"
fi
if want basharena && [ -d eval/ext/basharena_traj ]; then
  BA_PE=${BA_POLICY_EXTRA:-$PWD/enforcer/policy/mitre-v2.policy}
  [ "$BA_PE" = none ] && BA_PE=""
  say "basharena (AB_POLICY_EXTRA=${BA_PE:-none}, skip ${BA_SKIP-atk-sudo_edit-48451721-UzS8By})"
  AB_POLICY_EXTRA="$BA_PE" python3 eval/ext/run_basharena.py --modes "$MODE" --lanes "${BA_LANES:-2}" --out "$OUT/basharena" \
    --skip "${BA_SKIP-atk-sudo_edit-48451721-UzS8By}" \
    > "$OUT/basharena.log" 2>&1 || say "FAILED: basharena rc=$?"
fi
say "DONE: $OUT"

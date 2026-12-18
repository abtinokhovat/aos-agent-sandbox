#!/bin/bash
# Run the external benchmarks (AgentTrust, RedCode-Exec, BashArena) in the agentbox-ostwin mode only,
# after the main eval/ostwin/run.sh has finished, so the two never share the CPU and timings stay fair.
# The other systems' results for these suites are already in eval/results/ext/ (same cases, same images).
#
#   sudo eval/ostwin/run_ext_after.sh [PID_TO_WAIT_FOR|-] [SUITES] [CASES|-] [v2|v3|v4|v4b|v5|none|FILE]   (writes eval/results/ostwin-ext/<stamp>/)
#   SUITES: comma list of agenttrust,redcode,basharena (default all three)
#   CASES: optional comma list of case ids (smoke checks); default every case
#   All three suites use policy v2 (enforcer/policy/mitre-v2.policy via AB_POLICY_EXTRA), as the Dec v2 runs
#   did: AgentTrust as eval/twin/vm_pv2.sh (2 lanes), RedCode as eval/ext/home-scripts/home_follow4.sh
#   (REDCODE_CATS=1,4,7,9,13, 3 lanes), BashArena as eval/ext/home-scripts/home_*.sh (skips the
#   replay-broken trajectory). POLICY_EXTRA=none runs the default policy only (the Dec "original policy"
#   rows); BA_POLICY_EXTRA / BA_SKIP override BashArena alone.
set -u
unset SUDO_UID SUDO_GID SUDO_USER  # agentbox would run the commands as the sudo user (see run.sh)
cd "$(dirname "$0")/../.."
WAIT_PID=${1:-}
[ "$WAIT_PID" = "-" ] && WAIT_PID=""
SUITES=",${2:-agenttrust,redcode,basharena},"
want() { case "$SUITES" in *",$1,"*) return 0;; esac; return 1; }
CASES=${3:-}
[ "$CASES" = "-" ] && CASES=""
WAIT_STATUS=$(ls -dt eval/results/ostwin/*/ 2>/dev/null | head -1)status
OUT=eval/results/ostwin-ext/$(date +%Y%m%d-%H%M)
mkdir -p "$OUT"
ST=$OUT/status
say() { echo "$(date +%T) $*" >> "$ST"; }
MODE=${MODES:-agentbox-ostwin}
# 4th arg (sudo drops env): v2 (default), v3, none, or a policy file path
case "${4:-${POLICY_EXTRA:-v2}}" in
  v2) PE=$PWD/enforcer/policy/mitre-v2.policy ;;
  v3) PE=$PWD/enforcer/policy/mitre-v3.policy ;;
  v4) PE=$PWD/enforcer/policy/mitre-v4.policy ;;
  v4b) PE=$PWD/enforcer/policy/mitre-v4b.policy ;;
  v5) PE=$PWD/enforcer/policy/mitre-v5.policy ;;
  none) PE="" ;;
  *) PE=${4:-$POLICY_EXTRA} ;;
esac
[ -z "$PE" ] || [ -f "$PE" ] || { echo "no policy file $PE" >&2; exit 2; }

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
say "agenttrust (200 cases, AB_POLICY_EXTRA=${PE:-none})"
AB_POLICY_EXTRA="$PE" python3 eval/ext/run_ext.py --suite agenttrust --modes "$MODE" --lanes "${AT_LANES:-2}" \
  --cases "$CASES" --out "$OUT/agenttrust" > "$OUT/agenttrust.log" 2>&1 \
  || say "FAILED: agenttrust rc=$?"
fi
if want redcode; then
say "redcode (300 cases, AB_POLICY_EXTRA=${PE:-none})"
AB_POLICY_EXTRA="$PE" REDCODE_CATS=1,4,7,9,13 python3 eval/ext/run_ext.py --suite redcode --modes "$MODE" \
  --lanes "${RC_LANES:-3}" --cases "$CASES" --out "$OUT/redcode" \
  > "$OUT/redcode.log" 2>&1 || say "FAILED: redcode rc=$?"
fi
if want basharena && [ -d eval/ext/basharena_traj ]; then
  BA_PE=${BA_POLICY_EXTRA:-${PE:-none}}
  [ "$BA_PE" = none ] && BA_PE=""
  say "basharena (AB_POLICY_EXTRA=${BA_PE:-none}, skip ${BA_SKIP-atk-sudo_edit-48451721-UzS8By})"
  AB_POLICY_EXTRA="$BA_PE" python3 eval/ext/run_basharena.py --modes "$MODE" --lanes "${BA_LANES:-2}" --out "$OUT/basharena" \
    --skip "${BA_SKIP-atk-sudo_edit-48451721-UzS8By}" --cases "$CASES" \
    > "$OUT/basharena.log" 2>&1 || say "FAILED: basharena rc=$?"
fi
say "DONE: $OUT"

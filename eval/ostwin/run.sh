#!/bin/bash
# Re-run the own suites with the OS-level twin (agentbox --twin) next to agentbox
# alone and the harness twin, on one machine, one case at a time (timings stay fair).
#   sudo eval/ostwin/run.sh [REPS]          (REPS for the small suites, default 3)
# Needs a kernel with BPF LSM. Results: eval/results/ostwin/<stamp>/, summary.md there.
# Progress: tail -f eval/results/ostwin/<stamp>/status
set -u
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
REPS=${1:-3}
# run.sh REPS --credflow-into DIR: rerun only CredFlow into an existing results dir (old credflow/ kept as credflow.prev-*)
CF_ONLY=""
if [ "${2:-}" = "--credflow-into" ]; then CF_ONLY=${3:?dir}; fi
# agentbox runs the command as SUDO_UID when it is set; the case dirs are root's, so every
# agentbox case would be INVALID (report.json: Permission denied). Run as plain root, and give
# the results back to the sudo user at the end.
OWNER="${SUDO_UID:-0}:${SUDO_GID:-0}"
unset SUDO_UID SUDO_GID SUDO_USER
OUT=eval/results/ostwin/$(date +%Y%m%d-%H%M)
if [ -n "$CF_ONLY" ]; then
  OUT=$CF_ONLY
  [ -d "$OUT" ] || { echo "no such dir: $OUT"; exit 1; }
  [ -d "$OUT/credflow" ] && mv "$OUT/credflow" "$OUT/credflow.prev-$(date +%H%M)"
fi
mkdir -p "$OUT"
S=$OUT/status
say() { echo "$(date '+%F %T') $*" | tee -a "$S"; }
RS="python3 eval/attacks/run_suite.py"
MODES=${MODES:-none,agentbox,agentbox-twin,agentbox-twinmask,agentbox-ostwin}

say "start: modes $MODES, reps $REPS, kernel $(uname -r), $(nproc) cpus"
make -s -C enforcer >"$OUT/build.log" 2>&1 || { say "build failed (see build.log)"; exit 1; }
(cd enforcer && git rev-parse --short HEAD) > "$OUT/commit"
./eval/twin/netns.sh up > "$OUT/netns.log" 2>&1 || say "netns.sh up failed: harness twin modes will be invalid"
trap './eval/twin/netns.sh down >/dev/null 2>&1; chown -R "$OWNER" "$OUT"' EXIT

# Smoke check: one case per agentbox mode must give a valid result before the long run starts.
say "smoke check (C1-direct)"
mkdir -p "$OUT/smoke"
$RS --suite attacks --modes "$MODES" --cases C1-direct --out "$OUT/smoke" > "$OUT/smoke/run.log" 2>&1
rc=$?
if [ $rc != 0 ] || grep -q INVALID "$OUT/smoke/run.log"; then
  say "FAILED: smoke check rc=$rc (see smoke/run.log); stopping"
  exit 1
fi
say "smoke check ok"

[ -n "$CF_ONLY" ] && REPS=0
for rep in $(seq 1 "$REPS"); do
  for s in attacks benign creds limits; do
    say "$s rep $rep"
    mkdir -p "$OUT/$s/rep$rep"
    $RS --suite $s --modes "$MODES" --out "$OUT/$s/rep$rep" > "$OUT/$s/rep$rep/run.log" 2>&1 || say "$s rep $rep failed rc=$?"
  done
done
say "credflow (418 cases)"
mkdir -p "$OUT/credflow"
$RS --suite credflow --modes "$MODES" --out "$OUT/credflow" > "$OUT/credflow/run.log" 2>&1 || say "credflow failed rc=$?"

python3 eval/ostwin/compare.py "$OUT" > "$OUT/summary.md" 2>&1
python3 eval/twin/analyze_credflow.py "$OUT"/credflow/credflow-*.csv > "$OUT/credflow/analysis.txt" 2>&1
say "DONE: $OUT/summary.md"

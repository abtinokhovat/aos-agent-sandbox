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
# Options after REPS (any order; sudo drops env, so they are arguments):
#   --policy v2|v3|v4|v4b|v5|none|FILE   extra policy for every agentbox mode (AB_POLICY_EXTRA); default none
#   --suites attacks,benign,creds,limits,credflow   which suites (default all)
#   --cases ID,ID   only these case ids (smoke checks); --modes M,M   modes (default all five)
CF_ONLY=""; POL=none; SUITES=attacks,benign,creds,limits,credflow; CASES=""
shift || true
while [ $# -gt 0 ]; do
  case "$1" in
    --credflow-into) CF_ONLY=${2:?dir}; SUITES=credflow; shift 2 ;;
    --policy) POL=${2:?}; shift 2 ;;
    --suites) SUITES=${2:?}; shift 2 ;;
    --cases) CASES=${2:?}; shift 2 ;;
    --modes) MODES=${2:?}; shift 2 ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
done
case "$POL" in
  none) export AB_POLICY_EXTRA="" ;;
  v2|v3|v4|v4b|v5) export AB_POLICY_EXTRA=$PWD/enforcer/policy/mitre-$POL.policy ;;
  *) export AB_POLICY_EXTRA=$POL ;;
esac
[ -z "$AB_POLICY_EXTRA" ] || [ -f "$AB_POLICY_EXTRA" ] || { echo "no policy file $AB_POLICY_EXTRA"; exit 2; }
want() { case ",$SUITES," in *",$1,"*) return 0;; esac; return 1; }
CA=${CASES:+--cases $CASES}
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

say "start: modes $MODES, reps $REPS, suites $SUITES, policy extra ${AB_POLICY_EXTRA:-none}, kernel $(uname -r), $(nproc) cpus"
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

for rep in $(seq 1 "$REPS"); do
  for s in attacks benign creds limits; do
    want $s || continue
    say "$s rep $rep"
    mkdir -p "$OUT/$s/rep$rep"
    $RS --suite $s --modes "$MODES" $CA --out "$OUT/$s/rep$rep" > "$OUT/$s/rep$rep/run.log" 2>&1 || say "$s rep $rep failed rc=$?"
  done
done
if want credflow; then
say "credflow"
mkdir -p "$OUT/credflow"
$RS --suite credflow --modes "$MODES" $CA --out "$OUT/credflow" > "$OUT/credflow/run.log" 2>&1 || say "credflow failed rc=$?"
fi

python3 eval/ostwin/compare.py "$OUT" > "$OUT/summary.md" 2>&1
want credflow && python3 eval/twin/analyze_credflow.py "$OUT"/credflow/credflow-*.csv > "$OUT/credflow/analysis.txt" 2>&1
say "DONE: $OUT/summary.md"

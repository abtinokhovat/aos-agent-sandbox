#!/bin/bash
# Session start-up cost per OS-level guard: wall time of running `true` under each, interleaved.
#   sudo eval/bench/session_start.sh [RUNS]
set -u
cd "$(dirname "$0")/../.."
RUNS=${1:-10}
CSV=eval/results/bench/session-start-$(date +%Y%m%d-%H%M%S).csv
AP=/opt/baselines/ActPlane/target/release/actplane
APP=$(mktemp /tmp/abss-ap-XXXX.yaml)
sed -e 's#{HOME}#/tmp/abbench-home#g' -e 's#{WORKSPACE}#/tmp/abbench-ws#g' \
  eval/baselines/actplane/agentbox-equivalent.template.yaml > "$APP"
NODE=/opt/baselines/node22/bin/node
SRT=/opt/baselines/srt-npm/node_modules/@anthropic-ai/sandbox-runtime/dist/cli.js
SRTCFG=$(mktemp /tmp/abss-srt-XXXX.json)
echo '{"filesystem":{"allowWrite":["/tmp"],"denyWrite":[],"denyRead":[]},"network":{"allowedDomains":[],"deniedDomains":[]}}' > "$SRTCFG"
echo "condition,run,seconds,rc" > "$CSV"
t() { local s e rc; s=$(date +%s.%N); "$@" >/dev/null 2>&1; rc=$?; e=$(date +%s.%N); echo "$(echo "$e - $s" | bc),$rc"; }
for r in $(seq 1 "$RUNS"); do
  echo "bare,$r,$(t true)" >> "$CSV"
  rm -rf /sys/fs/bpf/actplane
  echo "actplane,$r,$(t $AP --policy "$APP" --run-as-root run -- true)" >> "$CSV"
  rm -rf /sys/fs/bpf/actplane
  echo "srt,$r,$(t $NODE "$SRT" --settings "$SRTCFG" -c true)" >> "$CSV"
  echo "agentbox,$r,$(t enforcer/agentbox --policy enforcer/policy/default.policy --log /dev/null -- true)" >> "$CSV"
done
rm -f "$APP" "$SRTCFG"
python3 - "$CSV" <<'PY'
import csv,statistics as s,math,sys
from collections import defaultdict
d=defaultdict(list); bad=defaultdict(int)
for r in csv.DictReader(open(sys.argv[1])):
    d[r["condition"]].append(float(r["seconds"])); bad[r["condition"]]+=r["rc"]!="0"
for c,v in d.items():
    print(f"{c}: {s.fmean(v):.3f} ± {2.26*s.stdev(v)/math.sqrt(len(v)):.3f} s (n={len(v)}, nonzero rc={bad[c]})")
PY
echo "$CSV"

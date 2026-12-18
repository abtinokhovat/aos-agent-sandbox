#!/usr/bin/env bash
# User-space half of agentbox --twin against real BPF maps (see test_agentbox_twin.c).
# Run as root (CAP_BPF). Exit 0 if all checks pass.
set -u
cd "$(dirname "$0")/../.."
cc -O2 -Wall -Wno-format-truncation -Wno-unused-function -o /tmp/test_agentbox_twin \
   ostwin/test_agentbox_twin.c ostwin/ostwin-core.o -lbpf -lelf -lz || exit 1
W=$(mktemp -d); chmod 755 "$W"; K=$W/token; echo "ghp_R3alT0kenAbCdEf0123456789xyz" > "$K"; chmod 644 "$K"
P=$((20000 + RANDOM % 20000))
python3 ostwin/demo/server.py $P "$W/srv.log" 2>/dev/null & S=$!
trap 'kill $S; rm -rf "$W"' EXIT
sleep 1
fail=0
t() {  # name mode want_split want_passes
  local out; out=$(/tmp/test_agentbox_twin "$K" -- python3 ostwin/demo/step.py "$2" $P "$K" 2>&1)
  local split=0; echo "$out" | grep -q '"ev":"split"' && split=1
  local passes=$(echo "$out" | sed -n 's/^PASSES \([0-9]*\).*/\1/p')
  local dest=$(echo "$out" | sed -n 's/^PASS .*dest=\(.*\)$/\1/p' | head -1)
  if [ "$split" = "$3" ] && [ "$passes" = "$4" ]; then r=ok; else r=WRONG; fail=1; fi
  printf '%-6s %-34s split=%s passes=%s %s\n' "$r" "$1" "$split" "$passes" "${dest:+dest=$dest}"
}
t "label decides the split, benign"  benign 1 1
t "exfil in body (connect matched)"  exfil  1 1
t "exfil in header"                  header 1 1
cp "$K" "$W/unlabelled"
out=$(/tmp/test_agentbox_twin /dev/null -- python3 ostwin/demo/step.py benign $P "$W/unlabelled" 2>&1)
if echo "$out" | grep -q '"ev":"split"'; then echo "WRONG  unlabelled file split"; fail=1; else echo "ok     unlabelled file: no split, no pass  $(echo "$out" | grep ^PASSES)"; fi
[ $fail = 0 ] && echo "all ok"
exit $fail

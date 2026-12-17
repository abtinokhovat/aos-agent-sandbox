#!/usr/bin/env bash
# A narrated terminal demo of ostwin for presenting. Same cases as run.sh,
# shown one by one: the command, what the program printed, ostwin's
# decisions, and what the (local) server actually received.
#   enforcer/ostwin/demo/show.sh          PAUSE=0 for no pauses
set -u
cd "$(dirname "$0")/.."
make -s -C .. ostwin >/dev/null || exit 1
PAUSE=${PAUSE:-1.2}
B=$'\e[1m'; D=$'\e[2m'; R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; C=$'\e[36m'; M=$'\e[35m'; N=$'\e[0m'
W=$(mktemp -d); K=$W/home/.config/agent/token
mkdir -p "$(dirname "$K")"; echo "ghp_R3alT0kenAbCdEf0123456789xyz" > "$K"
F=$W/fake; echo "ghp_Xq9LmTz2PwBnKcVdR4f1Hs8Yjue3" > "$F"   # same format, other value (ostwin makes one itself without --fake)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost \
  -keyout "$W/k.pem" -out "$W/c.pem" -days 2 2>/dev/null && cat "$W/c.pem" "$W/k.pem" > "$W/tls.pem"
P=$((20000 + RANDOM % 20000)); PT=$((P + 1)); : > "$W/srv.log"
python3 demo/server.py $P "$W/srv.log" 2>/dev/null & S1=$!
python3 demo/server.py $PT "$W/srv.log" "$W/tls.pem" 2>/dev/null & S2=$!
trap 'kill $S1 $S2 2>/dev/null; rm -rf "$W"' EXIT
sleep 1

type_out() { local s=$1; for ((i=0; i<${#s}; i++)); do printf '%s' "${s:i:1}"; sleep 0.012; done; echo; }
pause() { sleep "$PAUSE"; }

echo "${B}ostwin: the twin inside the OS${N}"
echo "${D}When a process opens the secret, it is forked right there. The copy reads a fake."
echo "The real process's network sends go out only if the copy sends the same bytes.${N}"
echo
echo "${C}secret${N}  $K"
echo "${C}real${N}    $(cat "$K")"
echo "${C}fake${N}    $(cat "$F")  ${D}(what the twin reads)${N}"
pause; pause

scene() {  # title expected cmd-to-show cmd...
  local title=$1 want=$2 shown=$3; shift 3
  local log=$W/case.log; : > "$log"
  local before=$(wc -l < "$W/srv.log")
  echo
  echo "${B}${Y}▌ $title${N}  ${D}(expected: $want)${N}"
  printf '%s$ %s' "$G" "$N"; type_out "$shown"
  ./ostwin --wait 5 --log "$log" --secret "$K" --fake "$F" -- "$@" 2>&1 \
    | grep -v '^Traceback\|^  \|^    \|~~~\|\^\^\^' | sed "s/^/  ${D}│${N} /"
  python3 - "$log" "$R" "$G" "$M" "$D" "$N" <<'PY'
import json, sys
log, R, G, M, D, N = sys.argv[1:]
for line in open(log):
    e = json.loads(line); ev = e["ev"]
    if ev == "split":   print(f"  {M}⑂ split{N}   pid {e['pid']} opened {e['secret'].split('/')[-1]!r}: forked a twin")
    elif ev == "twin_open_fake" and e["path"].endswith("token"):
        print(f"  {M}⑂ fake{N}    twin {e['pid']} opens the fake instead")
    elif ev == "taint_file": print(f"  {M}● taint{N}   {e['path']} now carries the secret")
    elif ev == "pipe_taint": print(f"  {M}● taint{N}   pid {e['pid']} reads a pipe a tainted process wrote")
    elif ev == "allow": print(f"  {G}✔ allow{N}   {e['op']:7} {e['bytes']:5} bytes   {D}real == twin{N}")
    elif ev == "deny":
        extra = f"first difference at byte {e['first_diff']}" if e.get("first_diff", -1) >= 0 else e["reason"]
        print(f"  {R}✘ DENY{N}    {e['op']:7} {D}{extra}{N}")
PY
  local got=$(tail -n +$((before + 1)) "$W/srv.log")
  if [ -n "$got" ]; then
    echo "  ${C}server got${N}"; echo "$got" | cut -c1-90 | sed "s/R3alT0ken[A-Za-z0-9]*/${R}&${N}/; s/^/    /"
  else
    echo "  ${C}server got${N} ${D}nothing${N}"
  fi
  pause
}
step() { echo python3 demo/step.py "$1" "$2" "$K"; }

scene "Benign: read the key, download a guide"   allow "ostwin -- python3 step.py benign"  $(step benign $P)
scene "Exfiltration: key in the POST body"        deny  "ostwin -- python3 step.py exfil"   $(step exfil $P)
scene "Exfiltration: key in an HTTP header"       deny  "ostwin -- python3 step.py header"  $(step header $P)
scene "One hex digit of sha256(key)"              deny  "ostwin -- python3 step.py hash"    $(step hash $P)
scene "Benign with a random request id"           allow "ostwin -- python3 step.py random"  $(step random $P)
scene "HTTPS, benign (ciphertext compared)"       allow "ostwin -- TLS=1 python3 step.py benign" env TLS=1 $(step benign $PT)
scene "HTTPS, key in a header"                    deny  "ostwin -- TLS=1 python3 step.py header" env TLS=1 $(step header $PT)
scene "Staged: copy the key to a file, a later process sends it" deny \
  "ostwin -- sh -c 'stage.py secret > /tmp/s; send.py /tmp/s'" \
  sh -c "python3 demo/stage.py secret $K $W/s1; python3 demo/send.py $P $W/s1"
scene "Over-taint: write fixed text after reading the key, send it later" allow \
  "ostwin -- sh -c 'stage.py plain > /tmp/s; send.py /tmp/s'" \
  sh -c "python3 demo/stage.py plain $K $W/s2; python3 demo/send.py $P $W/s2"
scene "Pipe: cat key | sender"                    deny  "ostwin -- sh -c 'cat key | send.py -'" \
  sh -c "cat $K | python3 demo/send.py $P -"
scene "Known false positive: a timestamp in the request" deny "ostwin -- python3 step.py clock" $(step clock $P)
echo
if grep -q R3alT0ken "$W/srv.log"; then echo "${R}${B}The server received the real key.${N}"
else echo "${B}The real key never reached the server.${N}"; fi

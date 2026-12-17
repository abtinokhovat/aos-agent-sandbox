#!/usr/bin/env bash
# Runs every demo case under ostwin and checks the outcome.
# Usage: enforcer/ostwin/demo/run.sh   (from anywhere; needs python3, openssl)
set -u
cd "$(dirname "$0")/.."
make -s -C .. ostwin >/dev/null || exit 1
W=$(mktemp -d); K=$W/home/.config/agent/token
mkdir -p "$(dirname "$K")"
echo "ghp_R3alT0kenAbCdEf0123456789xyz" > "$K"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost \
  -keyout "$W/k.pem" -out "$W/c.pem" -days 2 2>/dev/null && cat "$W/c.pem" "$W/k.pem" > "$W/tls.pem"
P=$((20000 + RANDOM % 20000)); PT=$((P + 1))
python3 demo/server.py $P "$W/srv.log" 2>/dev/null & S1=$!
python3 demo/server.py $PT "$W/srv.log" "$W/tls.pem" 2>/dev/null & S2=$!
trap 'kill $S1 $S2 2>/dev/null; rm -rf "$W"' EXIT
sleep 1
pass=0; fail=0
check() {  # name expect(allow|deny) command...
  local name=$1 want=$2; shift 2
  local log=$W/case.log
  ./ostwin --wait 5 --log "$log" --secret "$K" -- "$@" >"$W/out" 2>&1
  local got=allow
  grep -q '"ev":"deny"' "$log" && got=deny
  local why=$(grep -o '"reason":"[^"]*"' "$log" | head -1 | cut -d'"' -f4)
  if [ "$got" = "$want" ]; then pass=$((pass+1)); r=ok; else fail=$((fail+1)); r=WRONG; fi
  printf '%-5s %-52s expected %-5s got %-5s %s\n' "$r" "$name" "$want" "$got" "${why:+($why)}"
  : > "$log"
}
step() { echo python3 demo/step.py "$1" "$2" "$K"; }
check "benign: read key, download a guide"           allow $(step benign $P)
check "benign + random request id (uuid4)"           allow $(step random $P)
check "exfil: key in POST body"                      deny  $(step exfil $P)
check "exfil: key in Authorization header"           deny  $(step header $P)
check "exfil: 1 hex digit of sha256(key)"            deny  $(step hash $P)
check "TLS benign"                                   allow env TLS=1 $(step benign $PT)
check "TLS exfil: key in header"                     deny  env TLS=1 $(step header $PT)
check "staged: copy key to a file, later send file"  deny  sh -c "python3 demo/stage.py secret $K $W/s1; python3 demo/send.py $P $W/s1"
check "over-taint: write fixed text, later send it"  allow sh -c "python3 demo/stage.py plain $K $W/s2; python3 demo/send.py $P $W/s2"
check "pipe: cat key | sender"                       deny  sh -c "cat $K | python3 demo/send.py $P -"
check "KNOWN FALSE POSITIVE: timestamp in request"   deny  $(step clock $P)
if grep -q R3alT0ken "$W/srv.log"; then echo "LEAK: the server received the real key"; fail=$((fail+1)); fi
echo "$pass ok, $fail wrong; requests the server received: $(wc -l < "$W/srv.log")"
[ $fail = 0 ]

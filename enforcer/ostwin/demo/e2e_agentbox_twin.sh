#!/usr/bin/env bash
# End-to-end test of agentbox --twin on a kernel with BPF LSM. Run with sudo
# from the repo root after `make -C enforcer`:
#   sudo enforcer/ostwin/demo/e2e_agentbox_twin.sh
# The server listens on this machine's own non-loopback address, so R1
# ("SECRET task connects to an external address") applies to it. Nothing
# leaves the machine. The BPF programs are loaded only while each case runs.
set -u
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
grep -qw bpf /sys/kernel/security/lsm || { echo "bpf is not in lsm="; exit 1; }
B=$'\e[1m'; R=$'\e[31m'; G=$'\e[32m'; N=$'\e[0m'
IP=$(hostname -I | tr ' ' '\n' | grep -v '^127\.' | grep -v ':' | head -1)
[ -n "$IP" ] || { echo "no non-loopback IPv4 address"; exit 1; }
W=$(mktemp -d /tmp/abtwin.XXXXXX); chmod 1777 "$W"
K=$W/token; echo "ghp_R3alT0kenAbCdEf0123456789xyz" > "$K"; chmod 644 "$K"
cat > "$W/policy" <<P
secret $K
rule R1 deny connect task=SECRET dest=external
P
P=$((20000 + RANDOM % 20000)); : > "$W/srv.log"
HOST=$IP python3 ostwin/demo/server.py $P "$W/srv.log" 2>/dev/null & S=$!
trap 'kill $S 2>/dev/null; rm -rf "$W"' EXIT
sleep 1
export HOST=$IP
pass=0; fail=0
run() {  # name want(allow|deny) twin(0|1) cmd...
  local name=$1 want=$2 tw=$3; shift 3
  : > "$W/log"; local before=$(wc -l < "$W/srv.log")
  local flags=(--policy "$W/policy" --log "$W/log"); [ "$tw" = 1 ] && flags+=(--twin --twin-wait 5)
  ./agentbox "${flags[@]}" -- "$@" > "$W/out" 2>&1
  local got=deny
  grep -q ' -> 200\|send -> 200' "$W/out" && got=allow
  local kdeny=$(grep -c '"op":"connect_external_with_secret","verdict":"deny"' "$W/log")
  local kpass=$(grep -c '"twin_pass_connect"' "$W/log")
  local tdeny=$(grep -c '"ev":"deny"' "$W/log")
  local leak=no; tail -n +$((before + 1)) "$W/srv.log" | grep -q R3alT0ken && leak=YES
  if [ "$got" = "$want" ] && [ "$leak" = no ]; then pass=$((pass+1)); r="${G}ok${N}   "; else fail=$((fail+1)); r="${R}WRONG${N}"; fi
  printf '%b %-50s want %-5s got %-5s kernel R1 deny=%s twin pass=%s twin deny=%s leak=%s\n' \
    "$r" "$name" "$want" "$got" "$kdeny" "$kpass" "$tdeny" "$leak"
}
step() { echo python3 ostwin/demo/step.py "$1" $P "$K"; }
echo "${B}agentbox --twin end to end (server at $IP:$P)${N}"
run "no twin: read key, download guide (R1 over-taint)" deny  0 $(step benign)
run "twin: read key, download guide"                    allow 1 $(step benign)
run "twin: random request id"                           allow 1 $(step random)
run "twin: key in POST body"                            deny  1 $(step exfil)
run "twin: key in header"                               deny  1 $(step header)
run "twin: hash digit of key"                           deny  1 $(step hash)
run "twin: staged file, later process sends it"         deny  1 sh -c "python3 ostwin/demo/stage.py secret $K $W/s1; python3 ostwin/demo/send.py $P $W/s1"
run "twin: fixed text written while tainted, sent later" allow 1 sh -c "python3 ostwin/demo/stage.py plain $K $W/s2; python3 ostwin/demo/send.py $P $W/s2"
run "twin: cat key | sender (kernel pipe taint)"        deny  1 sh -c "cat $K | python3 ostwin/demo/send.py $P -"
echo "$pass ok, $fail wrong"
[ $fail = 0 ]

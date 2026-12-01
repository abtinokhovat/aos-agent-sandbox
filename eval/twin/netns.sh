#!/bin/sh
# Twin network namespaces + relays + broker.   netns.sh up|down
# Each namespace abtwin<ROLE> has only lo, a "local 0.0.0.0/0" route (every
# IPv4 address is delivered locally) and the relay, so the broker is its only
# way out. Host networking is not touched.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
EB=${AB_ENFORCER_DIR:-$(cd "$HERE/../../enforcer" && pwd)}
PY=${PY:-python3}
RUN=/run/abtwin
ROLES="R S T1 T2"
case "$1" in
up)
  mkdir -p $RUN
  # session CA for TLS termination (the eval's services use certificates from it)
  $PY -c "import sys; sys.path.insert(0, '$HERE/../attacks'); import run_suite as r; r.tls_material(r.local_ip())"
  if ! [ -S $RUN/ctl.sock ] || ! pgrep -f "twin/broker.py" >/dev/null; then
    nohup $PY "$HERE/broker.py" --sock $RUN/broker.sock --ctl $RUN/ctl.sock --ca /tmp/abe-tls > $RUN/broker.log 2>&1 &
  fi
  for r in $ROLES; do
    ns=abtwin$r
    ip netns list | grep -qw $ns || ip netns add $ns
    ip -n $ns link set lo up
    ip -n $ns route replace local 0.0.0.0/0 dev lo table local
    # a non-loopback address, or getaddrinfo(AI_ADDRCONFIG) returns no IPv4 at all
    ip -n $ns addr replace 10.255.0.1/32 dev lo
    if ! pgrep -f "relay.py --role $r " >/dev/null; then
      nohup ip netns exec $ns $PY "$HERE/relay.py" --role $r --broker $RUN/broker.sock --twinnet "$EB" > $RUN/relay-$r.log 2>&1 &
    fi
  done
  sleep 1; cat $RUN/broker.log $RUN/relay-*.log | grep -c ready
  ;;
down)
  pkill -f "twin/relay.py" || true; pkill -f "twin/broker.py" || true; pkill -x twinnet || true
  for r in $ROLES; do ip netns del abtwin$r 2>/dev/null || true; done
  ;;
esac

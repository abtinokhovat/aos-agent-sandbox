#!/bin/bash
# Stop a running eval/ostwin run (main suites and the queued external benchmarks) and its helpers.
#   sudo eval/ostwin/stop.sh
pkill -f ostwin/run_ext_after.sh
pkill -f ostwin/run.sh
pkill -f attacks/run_suite.py
pkill -f ext/run_ext.py
pkill -f ext/run_basharena.py
sleep 2
pkill -f 'agentbox --hold'
pkill -f eval/twin/relay.py
pkill -f eval/twin/broker.py
"$(dirname "$0")/../twin/netns.sh" down >/dev/null 2>&1
pgrep -af 'ostwin/run|run_suite|run_ext|run_basharena|agentbox --hold' || echo "stopped"

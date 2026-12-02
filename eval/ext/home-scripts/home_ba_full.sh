#!/bin/sh
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
rm -rf eval/results/ext/basharena && mkdir -p eval/results/ext/basharena
echo "$(date -Is) FULL BashArena start (all fixes; 4 lanes, 9 systems, srt sysctl 0)" >> $ST
python3 eval/ext/run_basharena.py --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull --lanes 4 --out eval/results/ext/basharena > eval/results/ext/basharena/run.log 2>&1
echo "$(date -Is) FULL BashArena done rc=$?" >> $ST

#!/bin/sh
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
echo 14 > /run/abx-slots/limit
echo "$(date -Is) runners restarted (net pool fix): main 16 lanes, v2 10 lanes, agentbox limit 14" >> $ST
( python3 eval/ext/run_basharena.py --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull --lanes 16 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena >> eval/results/ext/basharena/run.log 2>&1; echo "$(date -Is) ALL BashArena done rc=$?" >> $ST ) &
sleep 45
( AB_POLICY_EXTRA=/root/aos-agent-sandbox/enforcer/policy/mitre-v2.policy python3 eval/ext/run_basharena.py --modes agentbox,agentbox-twinfull,agentbox-allow-twin,srt-mask --lanes 10 --lane-offset 20 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena-pv2 >> eval/results/ext/basharena-pv2/run-a.log 2>&1; echo "$(date -Is) PV2 BashArena non-ActPlane done rc=$?" >> $ST ) &
sleep 90; sh /root/home_fwfix.sh > /root/fwfix-lanes26.out 2>&1
wait

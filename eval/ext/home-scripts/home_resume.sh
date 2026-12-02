#!/bin/sh
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null
echo "$(date -Is) after reboot: userns sysctl 0 for srt" >> /root/agentbox-changes.log
sh /root/home_fwfix.sh > /root/fwfix-reboot.out 2>&1
echo "$(date -Is) resumed after reboot (fixed agentbox teardown, 4-session limit): main 10 lanes, v2 4 lanes" >> $ST
( python3 eval/ext/run_basharena.py --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull --lanes 10 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena >> eval/results/ext/basharena/run.log 2>&1; echo "$(date -Is) ALL BashArena done rc=$?" >> $ST ) &
sleep 60
( AB_POLICY_EXTRA=/root/aos-agent-sandbox/enforcer/policy/mitre-v2.policy python3 eval/ext/run_basharena.py --modes agentbox,agentbox-twinfull,agentbox-allow-twin,srt-mask --lanes 4 --lane-offset 20 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena-pv2 >> eval/results/ext/basharena-pv2/run-a.log 2>&1; echo "$(date -Is) PV2 BashArena non-ActPlane done rc=$?" >> $ST ) &
sleep 60; sh /root/home_fwfix.sh >> /root/fwfix-reboot.out 2>&1   # bridges re-created by the runners
nohup /root/home_pv2_actplane.sh > /root/home_pv2_actplane.out 2>&1 &
wait

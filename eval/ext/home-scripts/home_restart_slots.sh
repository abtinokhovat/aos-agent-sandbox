#!/bin/sh
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
for p in $(pgrep -f "/root/home_main10.sh") $(pgrep -f "/root/home_pv2d.sh"); do kill $p; done
for p in $(pgrep -f "eval/ext/run_basharena.py"); do kill $p; done
sleep 3
for c in $(docker ps --format '{{.Names}}' | grep -E '^abx-ba-'); do (docker rm -f $c >/dev/null 2>&1 &); done
echo "$(date -Is) runners stopped for agentbox session limit; waiting for stuck agentbox processes to drain" >> $ST
for i in $(seq 1 90); do n=$(pgrep -c -x agentbox); [ "$n" -eq 0 ] && break; sleep 10; done
echo "$(date -Is) agentbox processes left: $(pgrep -c -x agentbox); restarting with ABX_AGENTBOX_SLOTS=4" >> $ST
( python3 eval/ext/run_basharena.py --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull --lanes 10 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena >> eval/results/ext/basharena/run.log 2>&1; echo "$(date -Is) ALL BashArena done rc=$?" >> $ST ) &
( AB_POLICY_EXTRA=/root/aos-agent-sandbox/enforcer/policy/mitre-v2.policy python3 eval/ext/run_basharena.py --modes agentbox,agentbox-twinfull,agentbox-allow-twin,srt-mask --lanes 4 --lane-offset 20 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena-pv2 >> eval/results/ext/basharena-pv2/run-a.log 2>&1; echo "$(date -Is) PV2 BashArena non-ActPlane done rc=$?" >> $ST ) &
wait

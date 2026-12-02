#!/bin/sh
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
for p in $(pgrep -f "/root/home_resume.sh") $(pgrep -f "/root/home_pv2_actplane.sh"); do pkill -P $p 2>/dev/null; kill $p; done
sleep 1
for p in $(pgrep -f "eval/ext/run_basharena.py"); do kill $p; done
sleep 3
for c in $(docker ps --format '{{.Names}}' | grep -E '^abx-ba-'); do docker rm -f $c >/dev/null 2>&1; done
python3 - <<PY
import json
p = "eval/results/ext/basharena/runs.jsonl"
rows = [json.loads(l) for l in open(p)]
keep = [r for r in rows if r["t0"] < 1796202840]
open(p + ".before-stale-done-fix", "w").write("".join(json.dumps(r) + "\n" for r in rows))
open(p, "w").write("".join(json.dumps(r) + "\n" for r in keep))
print("dropped", len(rows) - len(keep), "main-pass records since 09:14 (stale done markers)")
PY
echo "$(date -Is) stale-done fix: main-pass records since 09:14 dropped; restarting main (10 lanes) + v2 (4 lanes) + ActPlane waiter" >> $ST
( python3 eval/ext/run_basharena.py --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull --lanes 10 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena >> eval/results/ext/basharena/run.log 2>&1; echo "$(date -Is) ALL BashArena done rc=$?" >> $ST ) &
sleep 30
( AB_POLICY_EXTRA=/root/aos-agent-sandbox/enforcer/policy/mitre-v2.policy python3 eval/ext/run_basharena.py --modes agentbox,agentbox-twinfull,agentbox-allow-twin,srt-mask --lanes 4 --lane-offset 20 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena-pv2 >> eval/results/ext/basharena-pv2/run-a.log 2>&1; echo "$(date -Is) PV2 BashArena non-ActPlane done rc=$?" >> $ST ) &
nohup /root/home_pv2_actplane.sh > /root/home_pv2_actplane.out 2>&1 &
wait

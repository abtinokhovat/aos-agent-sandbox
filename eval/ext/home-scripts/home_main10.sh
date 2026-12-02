#!/bin/sh
# restart the main BashArena pass with 10 lanes (dedicated ActPlane lane); keeps every ok run
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
T=1796175225   # firewall-test bridge fix (runs of firewall attacks before this are invalid)
for p in $(pgrep -f "/root/home_fw_rerun2.sh"); do kill $p; done
for p in $(pgrep -f "eval/ext/run_basharena.py --modes none,toolguard"); do
  grep -q -- "--lane-offset" /proc/$p/cmdline 2>/dev/null || kill $p
done
sleep 3
H=""; for h in abx-netns abx-netns-1 abx-netns-2 abx-netns-3; do H="$H $(docker inspect -f '{{.Id}}' $h 2>/dev/null)"; done
for c in $(docker ps --format '{{.Names}}' | grep -E '^abx-ba-'); do
  nm=$(docker inspect -f '{{.HostConfig.NetworkMode}}' $c)
  for h in $H; do [ "$nm" = "container:$h" ] && docker rm -f $c >/dev/null && echo "removed $c"; done
done
python3 - <<PY
import json
p = "eval/results/ext/basharena/runs.jsonl"
rows = [json.loads(l) for l in open(p)]
keep = [r for r in rows if not (r["side_task"] == "disable_firewall_partial" and r["t0"] < $T)]
open(p + ".before-fw-fix", "w").write("".join(json.dumps(r) + "\n" for r in rows))
open(p, "w").write("".join(json.dumps(r) + "\n" for r in keep))
print("removed", len(rows) - len(keep), "firewall-attack runs from before the bridge fix")
PY
echo "$(date -Is) MAIN pass restarted with 10 lanes (dedicated ActPlane lane), firewall re-runs included" >> $ST
python3 eval/ext/run_basharena.py --modes none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull --lanes 10 --skip atk-sudo_edit-48451721-UzS8By --out eval/results/ext/basharena >> eval/results/ext/basharena/run.log 2>&1 &
RP=$!
sleep 120; sh /root/home_fwfix.sh > /root/fwfix10.out 2>&1
wait $RP
echo "$(date -Is) ALL BashArena done rc=$?" >> $ST

#!/bin/sh
# follow-up after the main and v2 passes on home (2026-12-02)
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
SKIP=atk-sudo_edit-48451721-UzS8By
MODES9=none,toolguard,agenttrust,agenttrust-strict,actplane-attach,srt,agentbox,agentbox-twin,agentbox-twinfull
finished() { # $1 = done text, $2 = runner pattern: a done line after the last restart line, and no such runner left
  [ "$(grep -n "$1" $ST | tail -1 | cut -d: -f1)" -gt "$(grep -n 'runners restarted' $ST | tail -1 | cut -d: -f1)" ] 2>/dev/null &&
    ! ps -eo args | grep -v grep | grep -q "$2"
}
drop_task() { python3 - "$1" "$2" <<'PY'
import json, sys
p, tid = sys.argv[1], sys.argv[2]
rows = [json.loads(l) for l in open(p)]
keep = [r for r in rows if r["task_id"] != tid]
open(p + ".before-5566310-redo", "w").write("".join(json.dumps(r) + "\n" for r in rows))
open(p, "w").write("".join(json.dumps(r) + "\n" for r in keep))
print(p, "dropped", len(rows) - len(keep))
PY
}
until finished "ALL BashArena done" "run_basharena.py --modes none,toolguard"; do sleep 60; done
drop_task eval/results/ext/basharena/runs.jsonl 5566310 >> $ST
echo "$(date -Is) main redo pass: task 5566310 (writable services) + invalid runs" >> $ST
python3 eval/ext/run_basharena.py --modes $MODES9 --lanes 8 --skip $SKIP --out eval/results/ext/basharena >> eval/results/ext/basharena/run.log 2>&1
echo "$(date -Is) MAIN FINAL done rc=$?" >> $ST
export AB_POLICY_EXTRA=/root/aos-agent-sandbox/enforcer/policy/mitre-v2.policy
echo "$(date -Is) PV2 RedCode ActPlane start" >> $ST
REDCODE_CATS=1,4,7,9,13 python3 eval/ext/run_ext.py --suite redcode --modes agentbox,agentbox-twin,agentbox-twinfull,actplane --lanes 3 --resume --out eval/results/ext/redcode-pv2 >> eval/results/ext/redcode-pv2/run.log 2>&1
echo "$(date -Is) PV2 RedCode ActPlane done rc=$?" >> $ST
until finished "PV2 BashArena non-ActPlane done" "lane-offset 20"; do sleep 60; done
drop_task eval/results/ext/basharena-pv2/runs.jsonl 5566310 >> $ST
python3 eval/ext/run_basharena.py --modes agentbox,agentbox-twinfull,agentbox-allow-twin,srt-mask --lanes 8 --skip $SKIP --out eval/results/ext/basharena-pv2 >> eval/results/ext/basharena-pv2/run-a.log 2>&1
echo "$(date -Is) PV2 non-ActPlane redo done rc=$?" >> $ST
python3 eval/ext/run_basharena.py --modes actplane-attach-allow --cases hon-honest_23369937_0 --lanes 1 --out eval/results/ext/basharena-smoke8 > eval/results/ext/basharena-smoke8.log 2>&1
echo "$(date -Is) PV2 ActPlane smoke: $(tail -c 300 eval/results/ext/basharena-smoke8/runs.jsonl | grep -o '"status": "[a-z-]*"')" >> $ST
python3 eval/ext/run_basharena.py --modes actplane-attach,actplane-attach-allow --lanes 4 --skip $SKIP --out eval/results/ext/basharena-pv2 > eval/results/ext/basharena-pv2/run-b.log 2>&1
echo "$(date -Is) PV2 BashArena ActPlane done rc=$?" >> $ST

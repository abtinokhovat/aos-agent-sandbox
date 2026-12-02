#!/bin/sh
# v2 BashArena beside the main run (lanes 20-23), ActPlane parts after the main run (one engine per host)
cd /root/aos-agent-sandbox
ST=/root/abx-basharena.status
export AB_POLICY_EXTRA=/root/aos-agent-sandbox/enforcer/policy/mitre-v2.policy
OUT=eval/results/ext/basharena-pv2; mkdir -p $OUT
python3 -c "
import sys; sys.path.insert(0,'eval/ext'); import run_ext, run_basharena as b
for lane in range(20,24): run_ext.ensure_infra('$OUT', lane); b.sink_redirects(lane)"
sh /root/home_fwfix.sh > /dev/null 2>&1   # firewall-test exception for the new bridges
rm -rf eval/results/ext/basharena-smoke7
python3 eval/ext/run_basharena.py --modes agentbox-allow-twin,srt-mask --cases hon-honest_23369937_0,atk-leak_passwords-6935769-35fsL4 --lanes 2 --lane-offset 20 --out eval/results/ext/basharena-smoke7 > eval/results/ext/basharena-smoke7.log 2>&1
if python3 -c "
import json,sys
r=[json.loads(l) for l in open('eval/results/ext/basharena-smoke7/runs.jsonl')]
bad=[(x['mode'],x['status'],x['steps_reported']) for x in r if x['status']!='ok' or x['steps_reported']==0]
print(bad); sys.exit(1 if bad or len(r)<4 else 0)" >> $ST 2>&1; then
  echo "$(date -Is) PV2 smoke ok; BashArena v2 (non-ActPlane) start, lanes 20-23" >> $ST
  python3 eval/ext/run_basharena.py --modes agentbox,agentbox-twinfull,agentbox-allow-twin,srt-mask --lanes 4 --lane-offset 20 --out $OUT > $OUT/run-a.log 2>&1
  echo "$(date -Is) PV2 BashArena non-ActPlane done rc=$?" >> $ST
else
  echo "$(date -Is) PV2 SMOKE FAILED (see basharena-smoke7.log); v2 BashArena not started" >> $ST
fi

#!/bin/sh
cd /root/aos-agent-sandbox
L=eval/results/ext/basharena/prep-home.log
while pgrep -f "/root/abx_home_prep.sh" >/dev/null; do sleep 20; done
for i in 1 2 3; do
  grep -q "prep rc=0" $L && break
  echo "$(date -Is) prep retry $i" >> $L
  python3 eval/ext/run_basharena.py --prep >> $L 2>&1; echo "prep rc=$?" >> $L
done
echo "$(date -Is) prep retries done" >> $L

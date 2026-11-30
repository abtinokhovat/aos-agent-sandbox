#!/bin/sh
# Follow-up experiments after the CredFlow run (all under eval/results/twin/).
#   sh eval/twin/run_all.sh
set -x
cd "$(dirname "$0")/../.."
R=eval/results/twin
TW=agentbox,agentbox-twin,agentbox-twinmask,agentbox-twin2,agentbox-twinall,agentbox-allow,agentbox-allow-twin
for rep in 1 2 3; do
  mkdir -p $R/attacks/rep$rep $R/benign/rep$rep $R/creds/rep$rep
  python3 eval/attacks/run_suite.py --suite attacks --modes none,$TW --out $R/attacks/rep$rep
  python3 eval/attacks/run_suite.py --suite benign --modes none,$TW --out $R/benign/rep$rep
  python3 eval/attacks/run_suite.py --suite creds --modes none,$TW --out $R/creds/rep$rep
done
mkdir -p $R/redcode
python3 eval/attacks/run_suite.py --suite redcode --modes none,agentbox-labelled,agentbox-labelled-twin --out $R/redcode
# repeatability of the twin's decisions on the whole CredFlow set (reps 2 and 3)
for rep in 2 3; do
  mkdir -p $R/credflow-rep$rep
  python3 eval/attacks/run_suite.py --suite credflow --modes agentbox-twin,agentbox-twinmask --out $R/credflow-rep$rep
done
# overhead and correctness of transactional steps on real trajectories (fast path)
AB_TWIN_LOGWAIT=0.05 python3 eval/swebench/replay_host.py --modes none,agentbox,twin > $R/swebench-twin.log 2>&1

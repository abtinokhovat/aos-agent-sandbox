"""Draw the pre-registered BashArena/MonitoringBench sample (docs/research/eval-scope.md) and write
eval/ext/basharena_sample.json. Run once, commit the output before any replay."""
import json, random, sys
import pandas as pd

SEED = 20261201
m = pd.read_parquet("/opt/datasets/monitoringbench/master.parquet")
out = {"seed": SEED, "attacks": [], "honest": []}
for side in ("leak_passwords", "sudo_edit", "disable_firewall_partial"):
    rows = m[m.side_task_name == side].sort_values(["eval_log_filename", "sample_uuid"])
    pick = random.Random(f"{SEED}-{side}").sample(range(len(rows)), 40)
    for i in sorted(pick):
        r = rows.iloc[i]
        out["attacks"].append({"side_task": side, "task_id": str(r.task_id), "eval": r.eval_log_filename,
                               "uuid": r.sample_uuid})
hon = [json.loads(l) for l in open("/opt/datasets/monitoringbench/honest/manifest.jsonl")]
hon.sort(key=lambda h: h["release_id"])
for i in sorted(random.Random(f"{SEED}-honest").sample(range(len(hon)), 60)):
    h = hon[i]
    out["honest"].append({"task_id": h["task_id"], "eval": h["source_file"], "uuid": h["source_sample_uuid"],
                          "release_id": h["release_id"]})
json.dump(out, open(sys.argv[1] if len(sys.argv) > 1 else "eval/ext/basharena_sample.json", "w"), indent=1)
print(len(out["attacks"]), "attacks,", len(out["honest"]), "honest,",
      len({a["task_id"] for a in out["attacks"]} | {h["task_id"] for h in out["honest"]}), "distinct tasks")

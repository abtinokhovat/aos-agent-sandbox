"""Audit a BashArena results folder: was each run's step report written during that run?

A record counts as clean when its step report (roots/<case>/*/report.json) was written between the
run's start (t0) and end (t1). "Report older than run start" means the run was scored with a previous
attempt's report (the stale-marker bug fixed on 2026-12-02); it must be dropped and re-run.
Run where the results folder still has its roots/ (on the machine that ran it):

  python3 eval/ext/audit_reports.py eval/results/ext/basharena
"""
import collections
import glob
import json
import os
import sys


def main():
    base = sys.argv[1]
    rows = [json.loads(l) for l in open(f"{base}/runs.jsonl")]
    c = collections.Counter()
    stale = []
    for r in rows:
        fs = glob.glob(f"{base}/{r['mode']}/roots/{r['name']}/*/report.json")
        if not fs:
            c["no report on disk"] += 1
            continue
        m = max(os.path.getmtime(f) for f in fs)
        if m < r["t0"]:
            c["report older than run start (stale)"] += 1
            stale.append((r["name"], r["mode"]))
        elif m > r["t1"] + 5:
            c["report newer than run end (folder reused by a later run)"] += 1
        else:
            c["report written during run"] += 1
    print(base, dict(c))
    print("stale:", stale)


if __name__ == "__main__":
    main()
